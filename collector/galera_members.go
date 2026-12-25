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

	"github.com/prometheus/client_golang/prometheus"
)

const (
	// The Galera library path when Galera is loaded, "none" on MariaDB without a
	// cluster, no row on MySQL and Percona Server. wsrep_on is no use: PXC only
	// has it as a session variable, and @@wsrep_on fails with error 1193 on MySQL.
	galeraProviderQuery = `SHOW GLOBAL VARIABLES LIKE 'wsrep_provider'`

	// mysql.wsrep_cluster_members comes with Galera 4 (MariaDB 10.4+, PXC 8.0+);
	// Galera 3 servers (PXC 5.7, MariaDB 10.3) only get the local state.
	galeraMembersTableQuery = `
		SELECT COUNT(*) FROM information_schema.TABLES
		 WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME = 'wsrep_cluster_members'
		`

	galeraMembersQuery = `
		SELECT node_uuid, cluster_uuid, node_name, node_incoming_address
		  FROM mysql.wsrep_cluster_members
		`

	// String status values, which global_status drops.
	galeraLocalStateQuery = `SHOW GLOBAL STATUS LIKE 'wsrep_local_state_comment'`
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

// ScrapeGaleraMembers collects Galera cluster membership.
type ScrapeGaleraMembers struct{}

// Name of the Scraper. Should be unique.
func (ScrapeGaleraMembers) Name() string {
	return "galera.members"
}

// Help describes the role of the Scraper.
func (ScrapeGaleraMembers) Help() string {
	return "Collect Galera cluster members from mysql.wsrep_cluster_members and the node's local state (any server with a Galera provider loaded)"
}

// Version of MySQL from which scraper is available.
func (ScrapeGaleraMembers) Version() float64 {
	return 5.6
}

// Scrape collects data from database connection and sends it over channel as prometheus metric.
func (ScrapeGaleraMembers) Scrape(ctx context.Context, instance *instance, ch chan<- prometheus.Metric, logger *slog.Logger) error {
	db := instance.getDB()

	var name, provider string
	err := db.QueryRowContext(ctx, galeraProviderQuery).Scan(&name, &provider)
	if err == sql.ErrNoRows {
		logger.Debug("Server has no Galera support")
		return nil
	}
	if err != nil {
		return err
	}
	if provider == "" || provider == "none" {
		logger.Debug("Galera replication not in use")
		return nil
	}

	// Local state first: it is available on Galera 3 and does not depend on the
	// member table queries below succeeding.
	var state string
	err = db.QueryRowContext(ctx, galeraLocalStateQuery).Scan(&name, &state)
	switch {
	case err == sql.ErrNoRows:
	case err != nil:
		return err
	default:
		ch <- prometheus.MustNewConstMetric(galeraLocalStateInfoDesc, prometheus.GaugeValue, 1, state)
	}

	var tables int
	if err := db.QueryRowContext(ctx, galeraMembersTableQuery).Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		logger.Debug("mysql.wsrep_cluster_members not available (Galera 3)")
		return nil
	}
	return scrapeGaleraMemberRows(ctx, db, ch)
}

func scrapeGaleraMemberRows(ctx context.Context, db *sql.DB, ch chan<- prometheus.Metric) error {
	rows, err := db.QueryContext(ctx, galeraMembersQuery)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var nodeUUID, clusterUUID, nodeName, incomingAddress sql.NullString
		if err := rows.Scan(&nodeUUID, &clusterUUID, &nodeName, &incomingAddress); err != nil {
			return err
		}
		ch <- prometheus.MustNewConstMetric(
			galeraMemberInfoDesc, prometheus.GaugeValue, 1,
			nodeUUID.String, clusterUUID.String, nodeName.String, incomingAddress.String,
		)
	}
	return rows.Err()
}

// check interface
var _ Scraper = ScrapeGaleraMembers{}
