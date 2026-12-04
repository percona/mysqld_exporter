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

// Scrape failed logins and password expiry per account from information_schema.USERS.

package collector

import (
	"context"
	"database/sql"
	"log/slog"
	"strings"

	"github.com/blang/semver/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// information_schema.USERS: MariaDB 11.5.
var scrapeMariaDBUsersMinVersion = semver.MustParse("11.5.0")

// Only accounts with failed logins or an expiry are returned, to keep one series
// per account off large servers. A zero PASSWORD_EXPIRATION_TIME means the
// password is already expired; UNIX_TIMESTAMP() turns it into NULL, so map it to 0.
const mariadbUsersQuery = `
	SELECT USER, PASSWORD_ERRORS,
	       IF(PASSWORD_EXPIRATION_TIME = 0, 0, UNIX_TIMESTAMP(PASSWORD_EXPIRATION_TIME))
	  FROM information_schema.USERS
	 WHERE PASSWORD_ERRORS > 0 OR PASSWORD_EXPIRATION_TIME IS NOT NULL
	`

var (
	mariadbUserPasswordErrorsDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, mariadb, "user_password_errors"),
		"Consecutive failed logins of the account, compared against max_password_errors. Only accounts with errors or a password expiry are reported.",
		[]string{"user", "host"}, nil,
	)
	mariadbUserPasswordExpirationDesc = prometheus.NewDesc(
		prometheus.BuildFQName(namespace, mariadb, "user_password_expiration_timestamp_seconds"),
		"Time the account's password expires, as a Unix timestamp; 0 if it has already expired. Only accounts with an expiry are reported.",
		[]string{"user", "host"}, nil,
	)
)

// ScrapeMariaDBUsers collects from information_schema.USERS.
type ScrapeMariaDBUsers struct{}

// Name of the Scraper. Should be unique.
func (ScrapeMariaDBUsers) Name() string {
	return "mariadb.users"
}

// Help describes the role of the Scraper.
func (ScrapeMariaDBUsers) Help() string {
	return "Collect failed logins and password expiry per account from information_schema.USERS (MariaDB 11.5+)"
}

// Version of MySQL from which scraper is available. See mariadbScraperVersion.
func (ScrapeMariaDBUsers) Version() float64 {
	return mariadbScraperVersion
}

// Scrape collects data from database connection and sends it over channel as prometheus metric.
func (ScrapeMariaDBUsers) Scrape(ctx context.Context, instance *instance, ch chan<- prometheus.Metric, logger *slog.Logger) error {
	if !mariadbOnly(instance, scrapeMariaDBUsersMinVersion, logger) {
		return nil
	}

	rows, err := instance.getDB().QueryContext(ctx, mariadbUsersQuery)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			account        string
			passwordErrors sql.NullFloat64
			expiration     sql.NullFloat64
		)
		if err := rows.Scan(&account, &passwordErrors, &expiration); err != nil {
			return err
		}
		user, host := splitMariaDBAccount(account)
		if passwordErrors.Valid {
			ch <- prometheus.MustNewConstMetric(mariadbUserPasswordErrorsDesc, prometheus.GaugeValue, passwordErrors.Float64, user, host)
		}
		if expiration.Valid {
			ch <- prometheus.MustNewConstMetric(mariadbUserPasswordExpirationDesc, prometheus.GaugeValue, expiration.Float64, user, host)
		}
	}
	return rows.Err()
}

// splitMariaDBAccount splits an account name in the 'user'@'host' form used by
// information_schema.USERS. MariaDB does not escape quotes inside the name
// (user "'x" on host "%" shows as two quotes, x, then '@'%'), so only the
// enclosing quotes are removed and the split is on the last '@'.
func splitMariaDBAccount(account string) (user, host string) {
	if len(account) >= 2 && account[0] == '\'' && account[len(account)-1] == '\'' {
		inner := account[1 : len(account)-1]
		if i := strings.LastIndex(inner, "'@'"); i >= 0 {
			return inner[:i], inner[i+len("'@'"):]
		}
		return inner, ""
	}
	return account, ""
}

// check interface
var _ Scraper = ScrapeMariaDBUsers{}
