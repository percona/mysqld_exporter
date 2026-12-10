// Copyright 2026 Percona LLC
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Scrape MariaDB thread pool state from information_schema.THREAD_POOL_*.

package collector

import (
	"context"
	"log/slog"
	"strconv"

	"github.com/blang/semver/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// information_schema.THREAD_POOL_*: MariaDB 10.5.
var scrapeMariaDBThreadPoolMinVersion = semver.MustParse("10.5.0")

const (
	mariadbThreadHandlingQuery = `SELECT @@thread_handling`

	mariadbThreadPoolGroupsQuery = `
		SELECT g.GROUP_ID, g.CONNECTIONS, g.THREADS, g.ACTIVE_THREADS, g.STANDBY_THREADS,
		       g.QUEUE_LENGTH, g.HAS_LISTENER, g.IS_STALLED,
		       COALESCE(q.OLDEST_QUEUEING_TIME_MICROSECONDS, 0)
		  FROM information_schema.THREAD_POOL_GROUPS g
		  LEFT JOIN (SELECT GROUP_ID, MAX(QUEUEING_TIME_MICROSECONDS) AS OLDEST_QUEUEING_TIME_MICROSECONDS
		               FROM information_schema.THREAD_POOL_QUEUES
		              GROUP BY GROUP_ID) q ON q.GROUP_ID = g.GROUP_ID
		`

	mariadbThreadPoolStatsQuery = `
		SELECT GROUP_ID, THREAD_CREATIONS, THREAD_CREATIONS_DUE_TO_STALL, WAKES, WAKES_DUE_TO_STALL,
		       THROTTLES, STALLS, POLLS_BY_LISTENER, POLLS_BY_WORKER, DEQUEUES_BY_LISTENER, DEQUEUES_BY_WORKER
		  FROM information_schema.THREAD_POOL_STATS
		`

	mariadbThreadPoolWaitsQuery = `SELECT REASON, COUNT FROM information_schema.THREAD_POOL_WAITS`
)

var (
	mariadbThreadPoolGroupDescs = []*prometheus.Desc{
		newMariaDBThreadPoolDesc("group_connections", "Number of client connections handled by the thread group."),
		newMariaDBThreadPoolDesc("group_threads", "Number of worker threads in the thread group."),
		newMariaDBThreadPoolDesc("group_active_threads", "Number of worker threads in the thread group that are executing a query."),
		newMariaDBThreadPoolDesc("group_standby_threads", "Number of worker threads in the thread group waiting for work."),
		newMariaDBThreadPoolDesc("group_queue_length", "Number of client requests queued in the thread group."),
		newMariaDBThreadPoolDesc("group_has_listener", "Whether the thread group has a listener thread (1) or not (0)."),
		newMariaDBThreadPoolDesc("group_is_stalled", "Whether the thread group is stalled (1) or not (0), see thread_pool_stall_limit."),
	}
	mariadbThreadPoolOldestQueuedDesc = newMariaDBThreadPoolDesc("group_oldest_queued_seconds",
		"Time the oldest queued request in the thread group has been waiting, 0 if none.")

	mariadbThreadPoolStatsDescs = []*prometheus.Desc{
		newMariaDBThreadPoolDesc("thread_creations_total", "Number of worker threads created in the thread group."),
		newMariaDBThreadPoolDesc("thread_creations_due_to_stall_total", "Number of worker threads created in the thread group because it was stalled."),
		newMariaDBThreadPoolDesc("wakes_total", "Number of standby worker threads woken up in the thread group."),
		newMariaDBThreadPoolDesc("wakes_due_to_stall_total", "Number of standby worker threads woken up in the thread group because it was stalled."),
		newMariaDBThreadPoolDesc("throttles_total", "Number of times thread creation was throttled in the thread group."),
		newMariaDBThreadPoolDesc("stalls_total", "Number of times the thread group was stalled."),
		newMariaDBThreadPoolDesc("polls_by_listener_total", "Number of network polls by the listener thread."),
		newMariaDBThreadPoolDesc("polls_by_worker_total", "Number of network polls by worker threads."),
		newMariaDBThreadPoolDesc("dequeues_by_listener_total", "Number of requests dequeued by the listener thread."),
		newMariaDBThreadPoolDesc("dequeues_by_worker_total", "Number of requests dequeued by worker threads."),
	}

	mariadbThreadPoolWaitsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, mariadb, "thread_pool_waits_total"),
		"Number of times worker threads waited, by reason.",
		[]string{"reason"}, nil,
	)
)

func newMariaDBThreadPoolDesc(name, help string) *prometheus.Desc {
	return prometheus.NewDesc(
		prometheus.BuildFQName(namespace, mariadb, "thread_pool_"+name),
		help,
		[]string{"group_id"}, nil,
	)
}

// ScrapeMariaDBThreadPool collects from information_schema.THREAD_POOL_*.
type ScrapeMariaDBThreadPool struct{}

// Name of the Scraper. Should be unique.
func (ScrapeMariaDBThreadPool) Name() string {
	return "mariadb.thread_pool"
}

// Help describes the role of the Scraper.
func (ScrapeMariaDBThreadPool) Help() string {
	return "Collect thread pool groups, queues, stats and waits from information_schema.THREAD_POOL_* (MariaDB 10.5+, thread_handling=pool-of-threads)"
}

// Version of MySQL from which scraper is available. See mariadbScraperVersion.
func (ScrapeMariaDBThreadPool) Version() float64 {
	return mariadbScraperVersion
}

// Scrape collects data from database connection and sends it over channel as prometheus metric.
func (ScrapeMariaDBThreadPool) Scrape(ctx context.Context, instance *instance, ch chan<- prometheus.Metric, logger *slog.Logger) error {
	if !mariadbOnly(instance, scrapeMariaDBThreadPoolMinVersion, logger) {
		return nil
	}
	db := instance.getDB()

	var threadHandling string
	if err := db.QueryRowContext(ctx, mariadbThreadHandlingQuery).Scan(&threadHandling); err != nil {
		return err
	}
	if threadHandling != "pool-of-threads" {
		logger.Debug("Thread pool not in use", "thread_handling", threadHandling)
		return nil
	}

	groupRows, err := db.QueryContext(ctx, mariadbThreadPoolGroupsQuery)
	if err != nil {
		return err
	}
	defer groupRows.Close()
	for groupRows.Next() {
		var (
			groupID          int64
			values           = make([]float64, len(mariadbThreadPoolGroupDescs))
			oldestQueuedUsec float64
			scanArgs         = []any{&groupID}
		)
		for i := range values {
			scanArgs = append(scanArgs, &values[i])
		}
		scanArgs = append(scanArgs, &oldestQueuedUsec)
		if err := groupRows.Scan(scanArgs...); err != nil {
			return err
		}
		group := strconv.FormatInt(groupID, 10)
		for i, desc := range mariadbThreadPoolGroupDescs {
			ch <- prometheus.MustNewConstMetric(desc, prometheus.GaugeValue, values[i], group)
		}
		ch <- prometheus.MustNewConstMetric(mariadbThreadPoolOldestQueuedDesc, prometheus.GaugeValue, oldestQueuedUsec/1e6, group)
	}
	if err := groupRows.Err(); err != nil {
		return err
	}

	statsRows, err := db.QueryContext(ctx, mariadbThreadPoolStatsQuery)
	if err != nil {
		return err
	}
	defer statsRows.Close()
	for statsRows.Next() {
		var (
			groupID  int64
			values   = make([]float64, len(mariadbThreadPoolStatsDescs))
			scanArgs = []any{&groupID}
		)
		for i := range values {
			scanArgs = append(scanArgs, &values[i])
		}
		if err := statsRows.Scan(scanArgs...); err != nil {
			return err
		}
		group := strconv.FormatInt(groupID, 10)
		for i, desc := range mariadbThreadPoolStatsDescs {
			ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, values[i], group)
		}
	}
	if err := statsRows.Err(); err != nil {
		return err
	}

	waitRows, err := db.QueryContext(ctx, mariadbThreadPoolWaitsQuery)
	if err != nil {
		return err
	}
	defer waitRows.Close()
	for waitRows.Next() {
		var (
			reason string
			count  float64
		)
		if err := waitRows.Scan(&reason, &count); err != nil {
			return err
		}
		ch <- prometheus.MustNewConstMetric(mariadbThreadPoolWaitsDesc, prometheus.CounterValue, count, reason)
	}
	return waitRows.Err()
}

// check interface
var _ Scraper = ScrapeMariaDBThreadPool{}
