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

// Scrape metadata locks, including BACKUP STAGE locks, from information_schema.METADATA_LOCK_INFO.

package collector

import (
	"context"
	"log/slog"

	"github.com/blang/semver/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// metadata_lock_info plugin: MariaDB 10.0.
var scrapeMariaDBMetadataLocksMinVersion = semver.MustParse("10.0.0")

const (
	// METADATA_LOCK_INFO comes from the metadata_lock_info plugin, which is not loaded by default.
	mariadbMetadataLockPluginQuery = `
		SELECT COUNT(*) FROM information_schema.PLUGINS
		 WHERE PLUGIN_NAME = 'METADATA_LOCK_INFO' AND PLUGIN_STATUS = 'ACTIVE'
		`

	mariadbMetadataLocksQuery = `
		SELECT LOCK_MODE, LOCK_TYPE, COUNT(*), MAX(LOCK_TIME_MS)
		  FROM information_schema.METADATA_LOCK_INFO
		 GROUP BY LOCK_MODE, LOCK_TYPE
		`
)

var (
	mariadbMetadataLocksDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, mariadb, "metadata_locks"),
		"Number of metadata locks held, by lock mode and type (BACKUP stage locks have lock_type \"Backup lock\").",
		[]string{"lock_mode", "lock_type"}, nil,
	)
	mariadbMetadataLockOldestDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, mariadb, "metadata_lock_oldest_seconds"),
		"Time the oldest metadata lock of this mode and type has been held.",
		[]string{"lock_mode", "lock_type"}, nil,
	)
)

// ScrapeMariaDBMetadataLocks collects from information_schema.METADATA_LOCK_INFO.
type ScrapeMariaDBMetadataLocks struct{}

// Name of the Scraper. Should be unique.
func (ScrapeMariaDBMetadataLocks) Name() string {
	return "mariadb.metadata_locks"
}

// Help describes the role of the Scraper.
func (ScrapeMariaDBMetadataLocks) Help() string {
	return "Collect metadata lock counts and ages from information_schema.METADATA_LOCK_INFO (MariaDB, needs the metadata_lock_info plugin)"
}

// Version of MySQL from which scraper is available. See mariadbScraperVersion.
func (ScrapeMariaDBMetadataLocks) Version() float64 {
	return mariadbScraperVersion
}

// Scrape collects data from database connection and sends it over channel as prometheus metric.
func (ScrapeMariaDBMetadataLocks) Scrape(ctx context.Context, instance *instance, ch chan<- prometheus.Metric, logger *slog.Logger) error {
	if !mariadbOnly(instance, scrapeMariaDBMetadataLocksMinVersion, logger) {
		return nil
	}
	db := instance.getDB()

	var pluginActive int
	if err := db.QueryRowContext(ctx, mariadbMetadataLockPluginQuery).Scan(&pluginActive); err != nil {
		return err
	}
	if pluginActive == 0 {
		logger.Debug("metadata_lock_info plugin not loaded")
		return nil
	}

	rows, err := db.QueryContext(ctx, mariadbMetadataLocksQuery)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			lockMode, lockType string
			count, oldestMs    float64
		)
		if err := rows.Scan(&lockMode, &lockType, &count, &oldestMs); err != nil {
			return err
		}
		ch <- prometheus.MustNewConstMetric(mariadbMetadataLocksDesc, prometheus.GaugeValue, count, lockMode, lockType)
		ch <- prometheus.MustNewConstMetric(mariadbMetadataLockOldestDesc, prometheus.GaugeValue, oldestMs/1000, lockMode, lockType)
	}
	return rows.Err()
}

// check interface
var _ Scraper = ScrapeMariaDBMetadataLocks{}
