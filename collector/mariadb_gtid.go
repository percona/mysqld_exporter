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

// Scrape MariaDB GTID positions per replication domain.

package collector

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/blang/semver/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// MariaDB GTID: 10.0.
var scrapeMariaDBGTIDMinVersion = semver.MustParse("10.0.0")

// The positions are strings, so global_variables drops them. Gtid_IO_Pos and
// Gtid_Slave_Pos of each replication connection come from slave_status.
const mariadbGTIDQuery = `SELECT @@gtid_binlog_pos, @@gtid_current_pos, @@gtid_slave_pos`

var mariadbGTIDSeqNoDesc = prometheus.NewDesc(
	prometheus.BuildFQName(namespace, mariadb, "gtid_seq_no"),
	"Sequence number of the last GTID per replication domain and server in @@gtid_<position>_pos (binlog: written to the binary log, current: last applied or written, slave: last applied by replication).",
	[]string{"position", "domain_id", "server_id"}, nil,
)

// ScrapeMariaDBGTID collects MariaDB GTID positions.
type ScrapeMariaDBGTID struct{}

// Name of the Scraper. Should be unique.
func (ScrapeMariaDBGTID) Name() string {
	return "mariadb.gtid"
}

// Help describes the role of the Scraper.
func (ScrapeMariaDBGTID) Help() string {
	return "Collect MariaDB GTID binlog, current and slave positions per domain (MariaDB only)"
}

// Version of MySQL from which scraper is available. See mariadbScraperVersion.
func (ScrapeMariaDBGTID) Version() float64 {
	return mariadbScraperVersion
}

// Scrape collects data from database connection and sends it over channel as prometheus metric.
func (ScrapeMariaDBGTID) Scrape(ctx context.Context, instance *instance, ch chan<- prometheus.Metric, logger *slog.Logger) error {
	if !mariadbOnly(instance, scrapeMariaDBGTIDMinVersion, logger) {
		return nil
	}

	var binlogPos, currentPos, slavePos sql.NullString
	if err := instance.getDB().QueryRowContext(ctx, mariadbGTIDQuery).Scan(&binlogPos, &currentPos, &slavePos); err != nil {
		return err
	}

	for _, p := range []struct {
		position string
		value    sql.NullString
	}{
		{"binlog", binlogPos},
		{"current", currentPos},
		{"slave", slavePos},
	} {
		for _, gtid := range parseMariaDBGTIDList(p.value.String) {
			ch <- prometheus.MustNewConstMetric(
				mariadbGTIDSeqNoDesc, prometheus.GaugeValue, float64(gtid.seqNo),
				p.position, gtid.domainID, gtid.serverID,
			)
		}
	}
	return nil
}

// check interface
var _ Scraper = ScrapeMariaDBGTID{}
