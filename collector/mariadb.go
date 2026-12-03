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

package collector

import (
	"log/slog"
	"strconv"
	"strings"

	"github.com/blang/semver/v4"
)

const (
	// Subsystem for the MariaDB-only collectors.
	mariadb = "mariadb"

	// Version() of every MariaDB-only scraper. The exporter compares Version()
	// as a float, so 10.11 sorts below 10.5; the real minimum version is
	// checked with semver by mariadbOnly instead.
	mariadbScraperVersion = 10.0
)

// mariadbOnly reports whether a MariaDB-only scraper should run against this
// instance: the server is MariaDB and at least minVersion. The scrapers are
// opt-in, but --collect.all enables them on MySQL too, where their tables
// don't exist; there they skip quietly instead of failing every scrape.
func mariadbOnly(instance *instance, minVersion semver.Version, logger *slog.Logger) bool {
	if instance.flavor != FlavorMariaDB {
		logger.Debug("Skipping MariaDB-only scraper", "flavor", instance.flavor)
		return false
	}
	if instance.version.LT(minVersion) {
		logger.Debug("Skipping scraper on older MariaDB", "version", instance.version.String(), "min_version", minVersion.String())
		return false
	}
	return true
}

// mariadbGTID is one domain-server-seq_no triplet of a MariaDB GTID position.
type mariadbGTID struct {
	domainID string
	serverID string
	seqNo    uint64
}

// parseMariaDBGTIDList parses a MariaDB GTID position such as "0-1-12345,1-2-678".
// Malformed entries are skipped.
func parseMariaDBGTIDList(value string) []mariadbGTID {
	var gtids []mariadbGTID
	for _, gtid := range strings.Split(value, ",") {
		parts := strings.Split(strings.TrimSpace(gtid), "-")
		if len(parts) != 3 {
			continue
		}
		seqNo, err := strconv.ParseUint(parts[2], 10, 64)
		if err != nil {
			continue
		}
		gtids = append(gtids, mariadbGTID{domainID: parts[0], serverID: parts[1], seqNo: seqNo})
	}
	return gtids
}
