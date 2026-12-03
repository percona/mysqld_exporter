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

// Scrape Galera cluster membership from mysql.wsrep_cluster_members.

package collector

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/blang/semver/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// mysql.wsrep_cluster_members (Galera 4): MariaDB 10.4.
var scrapeMariaDBWsrepMembersMinVersion = semver.MustParse("10.4.0")

const (
	mariadbWsrepOnQuery = `SELECT @@wsrep_on`

	// mysql.wsrep_cluster_members (Galera 4) only exists while wsrep is on.
	mariadbWsrepMembersQuery = `
		SELECT node_uuid, cluster_uuid, node_name, node_incoming_address
		  FROM mysql.wsrep_cluster_members
		`

	// String status values, which global_status drops.
	mariadbWsrepLocalStateQuery = `SHOW GLOBAL STATUS LIKE 'wsrep_local_state_comment'`
)

var (
	galeraMemberInfoDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "galera", "member_info"),
		"Members of the Galera cluster as seen by this node, from mysql.wsrep_cluster_members.",
		[]string{"node_uuid", "cluster_uuid", "node_name", "node_incoming_address"}, nil,
	)
	galeraLocalStateInfoDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "galera", "local_state_info"),
		"Galera state of this node, from wsrep_local_state_comment (Synced, Donor/Desynced, Joining, ...).",
		[]string{"state"}, nil,
	)
)

// ScrapeMariaDBWsrepMembers collects Galera cluster membership.
type ScrapeMariaDBWsrepMembers struct{}

// Name of the Scraper. Should be unique.
func (ScrapeMariaDBWsrepMembers) Name() string {
	return "mariadb.wsrep_members"
}

// Help describes the role of the Scraper.
func (ScrapeMariaDBWsrepMembers) Help() string {
	return "Collect Galera cluster members from mysql.wsrep_cluster_members and the node's local state (MariaDB 10.4+, wsrep_on=ON)"
}

// Version of MySQL from which scraper is available. See mariadbScraperVersion.
func (ScrapeMariaDBWsrepMembers) Version() float64 {
	return mariadbScraperVersion
}

// Scrape collects data from database connection and sends it over channel as prometheus metric.
func (ScrapeMariaDBWsrepMembers) Scrape(ctx context.Context, instance *instance, ch chan<- prometheus.Metric, logger *slog.Logger) error {
	if !mariadbOnly(instance, scrapeMariaDBWsrepMembersMinVersion, logger) {
		return nil
	}
	db := instance.getDB()

	var wsrepOn bool
	if err := db.QueryRowContext(ctx, mariadbWsrepOnQuery).Scan(&wsrepOn); err != nil {
		return err
	}
	if !wsrepOn {
		logger.Debug("Galera replication not in use")
		return nil
	}

	memberRows, err := db.QueryContext(ctx, mariadbWsrepMembersQuery)
	if err != nil {
		return err
	}
	defer memberRows.Close()
	for memberRows.Next() {
		var nodeUUID, clusterUUID, nodeName, incomingAddress sql.NullString
		if err := memberRows.Scan(&nodeUUID, &clusterUUID, &nodeName, &incomingAddress); err != nil {
			return err
		}
		ch <- prometheus.MustNewConstMetric(
			galeraMemberInfoDesc, prometheus.GaugeValue, 1,
			nodeUUID.String, clusterUUID.String, nodeName.String, incomingAddress.String,
		)
	}
	if err := memberRows.Err(); err != nil {
		return err
	}

	var name, state string
	err = db.QueryRowContext(ctx, mariadbWsrepLocalStateQuery).Scan(&name, &state)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	ch <- prometheus.MustNewConstMetric(galeraLocalStateInfoDesc, prometheus.GaugeValue, 1, state)
	return nil
}

// check interface
var _ Scraper = ScrapeMariaDBWsrepMembers{}
