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
	"context"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/blang/semver/v4"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/promslog"
	"github.com/smartystreets/goconvey/convey"
)

func newMariaDBTestInstance(t *testing.T, flavor, version string) (*instance, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("error opening a stub database connection: %s", err)
	}
	t.Cleanup(func() { db.Close() })
	return &instance{db: db, flavor: flavor, version: semver.MustParse(version)}, mock
}

// scrapeMariaDB runs the scraper and returns every metric it sent.
func scrapeMariaDB(t *testing.T, s Scraper, inst *instance) []MetricResult {
	t.Helper()
	ch := make(chan prometheus.Metric)
	go func() {
		if err := s.Scrape(context.Background(), inst, ch, promslog.NewNopLogger()); err != nil {
			t.Errorf("error calling function on test: %s", err)
		}
		close(ch)
	}()
	var got []MetricResult
	for m := range ch {
		got = append(got, readMetric(m))
	}
	return got
}

func TestMariaDBScrapersSkipMySQL(t *testing.T) {
	for _, s := range []Scraper{
		ScrapeMariaDBGTID{},
		ScrapeMariaDBThreadPool{},
		ScrapeMariaDBWsrepMembers{},
		ScrapeMariaDBUsers{},
		ScrapeMariaDBMetadataLocks{},
	} {
		t.Run(s.Name(), func(t *testing.T) {
			inst, mock := newMariaDBTestInstance(t, FlavorMySQL, "8.4.0")
			// No query expectations: any query fails the scrape.
			if got := scrapeMariaDB(t, s, inst); len(got) != 0 {
				t.Errorf("expected no metrics on MySQL, got %v", got)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("there were unfulfilled exceptions: %s", err)
			}
		})
	}
}

func TestMariaDBOnlyVersionGate(t *testing.T) {
	min := semver.MustParse("10.5.0")
	convey.Convey("MariaDB version gate", t, func() {
		for version, want := range map[string]bool{
			"10.4.34": false,
			"10.5.0":  true,
			// Compared as floats, 10.11 < 10.5; the gate must use semver.
			"10.11.20": true,
			"11.8.10":  true,
		} {
			inst := &instance{flavor: FlavorMariaDB, version: semver.MustParse(version)}
			convey.So(mariadbOnly(inst, min, promslog.NewNopLogger()), convey.ShouldEqual, want)
		}
		inst := &instance{flavor: FlavorMySQL, version: semver.MustParse("11.0.0")}
		convey.So(mariadbOnly(inst, min, promslog.NewNopLogger()), convey.ShouldBeFalse)
	})
}

func TestMariaDBScrapersSkipOldMariaDB(t *testing.T) {
	for _, tc := range []struct {
		scraper Scraper
		version string
	}{
		{ScrapeMariaDBThreadPool{}, "10.4.34"},
		{ScrapeMariaDBWsrepMembers{}, "10.3.39"},
		{ScrapeMariaDBUsers{}, "11.4.5"},
	} {
		t.Run(tc.scraper.Name(), func(t *testing.T) {
			inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, tc.version)
			if got := scrapeMariaDB(t, tc.scraper, inst); len(got) != 0 {
				t.Errorf("expected no metrics on MariaDB %s, got %v", tc.version, got)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("there were unfulfilled exceptions: %s", err)
			}
		})
	}
}

func TestParseMariaDBGTIDList(t *testing.T) {
	convey.Convey("GTID list parsing", t, func() {
		convey.So(parseMariaDBGTIDList(""), convey.ShouldBeEmpty)
		convey.So(parseMariaDBGTIDList("0-1-12345, 1-2-678,bogus,2-3-x"), convey.ShouldResemble, []mariadbGTID{
			{domainID: "0", serverID: "1", seqNo: 12345},
			{domainID: "1", serverID: "2", seqNo: 678},
		})
	})
}

func TestScrapeMariaDBGTID(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "11.4.0")
	mock.ExpectQuery(sanitizeQuery(mariadbGTIDQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"@@gtid_binlog_pos", "@@gtid_current_pos", "@@gtid_slave_pos"}).
			AddRow("0-1-100,1-2-7", "0-1-100,1-2-7", ""))

	got := scrapeMariaDB(t, ScrapeMariaDBGTID{}, inst)
	convey.Convey("Metrics comparison", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: labelMap{"position": "binlog", "domain_id": "0", "server_id": "1"}, value: 100, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"position": "binlog", "domain_id": "1", "server_id": "2"}, value: 7, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"position": "current", "domain_id": "0", "server_id": "1"}, value: 100, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"position": "current", "domain_id": "1", "server_id": "2"}, value: 7, metricType: dto.MetricType_GAUGE},
		})
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeMariaDBThreadPool(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "10.11.20")
	mock.ExpectQuery(sanitizeQuery(mariadbThreadHandlingQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"@@thread_handling"}).AddRow("pool-of-threads"))
	mock.ExpectQuery(sanitizeQuery(mariadbThreadPoolGroupsQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"GROUP_ID", "CONNECTIONS", "THREADS", "ACTIVE_THREADS", "STANDBY_THREADS",
			"QUEUE_LENGTH", "HAS_LISTENER", "IS_STALLED", "OLDEST"}).
			AddRow(0, 12, 4, 3, 1, 5, 1, 1, 2500000))
	mock.ExpectQuery(sanitizeQuery(mariadbThreadPoolStatsQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"GROUP_ID", "THREAD_CREATIONS", "THREAD_CREATIONS_DUE_TO_STALL", "WAKES", "WAKES_DUE_TO_STALL",
			"THROTTLES", "STALLS", "POLLS_BY_LISTENER", "POLLS_BY_WORKER", "DEQUEUES_BY_LISTENER", "DEQUEUES_BY_WORKER"}).
			AddRow(0, 10, 2, 30, 4, 5, 6, 70, 80, 90, 100))
	mock.ExpectQuery(sanitizeQuery(mariadbThreadPoolWaitsQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"REASON", "COUNT"}).AddRow("ROW_LOCK", 3).AddRow("NET", 32))

	g := labelMap{"group_id": "0"}
	gauge, counter := dto.MetricType_GAUGE, dto.MetricType_COUNTER
	got := scrapeMariaDB(t, ScrapeMariaDBThreadPool{}, inst)
	convey.Convey("Metrics comparison", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: g, value: 12, metricType: gauge},
			{labels: g, value: 4, metricType: gauge},
			{labels: g, value: 3, metricType: gauge},
			{labels: g, value: 1, metricType: gauge},
			{labels: g, value: 5, metricType: gauge},
			{labels: g, value: 1, metricType: gauge},
			{labels: g, value: 1, metricType: gauge},
			{labels: g, value: 2.5, metricType: gauge},
			{labels: g, value: 10, metricType: counter},
			{labels: g, value: 2, metricType: counter},
			{labels: g, value: 30, metricType: counter},
			{labels: g, value: 4, metricType: counter},
			{labels: g, value: 5, metricType: counter},
			{labels: g, value: 6, metricType: counter},
			{labels: g, value: 70, metricType: counter},
			{labels: g, value: 80, metricType: counter},
			{labels: g, value: 90, metricType: counter},
			{labels: g, value: 100, metricType: counter},
			{labels: labelMap{"reason": "ROW_LOCK"}, value: 3, metricType: counter},
			{labels: labelMap{"reason": "NET"}, value: 32, metricType: counter},
		})
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeMariaDBThreadPoolNotInUse(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "11.4.0")
	mock.ExpectQuery(sanitizeQuery(mariadbThreadHandlingQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"@@thread_handling"}).AddRow("one-thread-per-connection"))

	if got := scrapeMariaDB(t, ScrapeMariaDBThreadPool{}, inst); len(got) != 0 {
		t.Errorf("expected no metrics without the thread pool, got %v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeMariaDBWsrepMembers(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "11.4.0")
	mock.ExpectQuery(sanitizeQuery(mariadbWsrepOnQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"@@wsrep_on"}).AddRow(1))
	mock.ExpectQuery(sanitizeQuery(mariadbWsrepMembersQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"node_uuid", "cluster_uuid", "node_name", "node_incoming_address"}).
			AddRow("u1", "c1", "db-01", "10.0.0.1:3306").
			AddRow("u2", "c1", "db-02", "10.0.0.2:3306"))
	mock.ExpectQuery(sanitizeQuery(mariadbWsrepLocalStateQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"Variable_name", "Value"}).AddRow("wsrep_local_state_comment", "Synced"))

	got := scrapeMariaDB(t, ScrapeMariaDBWsrepMembers{}, inst)
	convey.Convey("Metrics comparison", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: labelMap{"node_uuid": "u1", "cluster_uuid": "c1", "node_name": "db-01", "node_incoming_address": "10.0.0.1:3306"}, value: 1, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"node_uuid": "u2", "cluster_uuid": "c1", "node_name": "db-02", "node_incoming_address": "10.0.0.2:3306"}, value: 1, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"state": "Synced"}, value: 1, metricType: dto.MetricType_GAUGE},
		})
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeMariaDBWsrepMembersOff(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "11.4.0")
	mock.ExpectQuery(sanitizeQuery(mariadbWsrepOnQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"@@wsrep_on"}).AddRow(0))

	if got := scrapeMariaDB(t, ScrapeMariaDBWsrepMembers{}, inst); len(got) != 0 {
		t.Errorf("expected no metrics with wsrep off, got %v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeMariaDBUsers(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "11.8.0")
	mock.ExpectQuery(sanitizeQuery(mariadbUsersQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"USER", "PASSWORD_ERRORS", "EXPIRATION"}).
			AddRow("'app'@'10.%'", 3, nil).
			AddRow("'mariadb.sys'@'localhost'", 0, 0).
			AddRow("'batch'@'%'", nil, 1798761600))

	got := scrapeMariaDB(t, ScrapeMariaDBUsers{}, inst)
	convey.Convey("Metrics comparison", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: labelMap{"user": "app", "host": "10.%"}, value: 3, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"user": "mariadb.sys", "host": "localhost"}, value: 0, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"user": "mariadb.sys", "host": "localhost"}, value: 0, metricType: dto.MetricType_GAUGE},
			{labels: labelMap{"user": "batch", "host": "%"}, value: 1798761600, metricType: dto.MetricType_GAUGE},
		})
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestSplitMariaDBAccount(t *testing.T) {
	convey.Convey("Account splitting", t, func() {
		for account, want := range map[string][2]string{
			"'root'@'localhost'": {"root", "localhost"},
			"'a@b'@'%'":          {"a@b", "%"},
			"'role'":             {"role", ""},
		} {
			user, host := splitMariaDBAccount(account)
			convey.So([2]string{user, host}, convey.ShouldResemble, want)
		}
	})
}

func TestScrapeMariaDBMetadataLocks(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "10.11.0")
	mock.ExpectQuery(sanitizeQuery(mariadbMetadataLockPluginQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"COUNT(*)"}).AddRow(1))
	mock.ExpectQuery(sanitizeQuery(mariadbMetadataLocksQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"LOCK_MODE", "LOCK_TYPE", "COUNT(*)", "MAX(LOCK_TIME_MS)"}).
			AddRow("MDL_BACKUP_DDL", "Backup lock", 1, 125000).
			AddRow("MDL_SHARED_WRITE", "Table metadata lock", 4, 300))

	got := scrapeMariaDB(t, ScrapeMariaDBMetadataLocks{}, inst)
	backup := labelMap{"lock_mode": "MDL_BACKUP_DDL", "lock_type": "Backup lock"}
	write := labelMap{"lock_mode": "MDL_SHARED_WRITE", "lock_type": "Table metadata lock"}
	convey.Convey("Metrics comparison", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: backup, value: 1, metricType: dto.MetricType_GAUGE},
			{labels: backup, value: 125, metricType: dto.MetricType_GAUGE},
			{labels: write, value: 4, metricType: dto.MetricType_GAUGE},
			{labels: write, value: 0.3, metricType: dto.MetricType_GAUGE},
		})
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeMariaDBMetadataLocksNoPlugin(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMariaDB, "10.11.0")
	mock.ExpectQuery(sanitizeQuery(mariadbMetadataLockPluginQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"COUNT(*)"}).AddRow(0))

	if got := scrapeMariaDB(t, ScrapeMariaDBMetadataLocks{}, inst); len(got) != 0 {
		t.Errorf("expected no metrics without the plugin, got %v", got)
	}
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}
