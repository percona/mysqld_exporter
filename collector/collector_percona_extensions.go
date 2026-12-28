// Copyright 2018 The Prometheus Authors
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

package collector

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"

	"github.com/alecthomas/kingpin/v2"
	"github.com/go-sql-driver/mysql"
	"github.com/prometheus/client_golang/prometheus"
)

var collectorFailuresAsError = kingpin.Flag(
	"collector.failures.error",
	"Log collector failures as errors (Debug by default, except missing privileges)").Bool()

// permissionErrors are the MySQL errors a missing grant produces. Unlike a feature this server
// doesn't have (PMM-10049), they always mean the monitoring user needs fixing, so they are logged
// as errors even without --collector.failures.error.
var permissionErrors = map[uint16]struct{}{
	1044: {}, // ER_DBACCESS_DENIED_ERROR
	1045: {}, // ER_ACCESS_DENIED_ERROR
	1142: {}, // ER_TABLEACCESS_DENIED_ERROR
	1143: {}, // ER_COLUMNACCESS_DENIED_ERROR
	1227: {}, // ER_SPECIFIC_ACCESS_DENIED_ERROR
}

func isPermissionError(err error) bool {
	var mysqlErr *mysql.MySQLError
	if !errors.As(err, &mysqlErr) {
		return false
	}
	_, ok := permissionErrors[mysqlErr.Number]
	return ok
}

// logScraperError logs a failed scrape at Debug, or at Error with --collector.failures.error or
// when the error is a missing privilege.
func (e *Exporter) logScraperError(scraper Scraper, err error) {
	level := slog.LevelDebug
	if *collectorFailuresAsError || isPermissionError(err) {
		level = slog.LevelError
	}
	e.logger.Log(context.Background(), level, "Error from scraper", "scraper", scraper.Name(), "target", e.getTargetFromDsn(), "err", err)
}

// withPerconaScrapers adds the scrapers maintained by Percona to the upstream ones.
func withPerconaScrapers(scrapers []Scraper) []Scraper {
	return append(scrapers,
		PScrapeGlobalStatus{},
		ScrapePlugins{},
		PScrapeProcesslist{},
		PScrapeInnodbCmp{},
		PScrapeInnodbCmpMem{},
		ScrapeCustomQuery{Resolution: HR},
		ScrapeCustomQuery{Resolution: MR},
		ScrapeCustomQuery{Resolution: LR},
		NewStandardGo(),
		NewStandardProcess(),
	)
}

// The fork exposes every SHOW GLOBAL STATUS and SHOW SLAVE STATUS value as untyped.
func init() {
	clear(globalStatusMetricTypes)
	clear(slaveStatusMetricTypes)
}

/* percona private accessors */

const InformationSchema = informationSchema
const Namespace = namespace

func NewDesc(subsystem, name, help string) *prometheus.Desc {
	return newDesc(subsystem, name, help)
}

func ParseStatus(data sql.RawBytes) (float64, bool) {
	return parseStatus(data)
}

func ValidPrometheusName(s string) string {
	return validPrometheusName(s)
}
