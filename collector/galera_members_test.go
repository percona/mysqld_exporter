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
	"errors"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/promslog"
	"github.com/smartystreets/goconvey/convey"
)

func expectGaleraProvider(mock sqlmock.Sqlmock) {
	mock.ExpectQuery(sanitizeQuery(galeraProviderQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"Variable_name", "Value"}).AddRow("wsrep_provider", "/usr/lib/galera/libgalera_smm.so"))
}

func TestScrapeGaleraMembers(t *testing.T) {
	// Galera 4 on both flavors: MariaDB 10.4+ and PXC 8.0 (detected as mysql).
	for _, tc := range []struct{ flavor, version string }{
		{FlavorMariaDB, "11.4.0"},
		{FlavorMySQL, "8.0.42"},
	} {
		t.Run(tc.flavor, func(t *testing.T) {
			inst, mock := newMariaDBTestInstance(t, tc.flavor, tc.version)
			expectGaleraProvider(mock)
			mock.ExpectQuery(sanitizeQuery(galeraLocalStateQuery)).WillReturnRows(
				sqlmock.NewRows([]string{"Variable_name", "Value"}).AddRow("wsrep_local_state_comment", "Synced"))
			mock.ExpectQuery(sanitizeQuery(galeraMembersTableQuery)).WillReturnRows(
				sqlmock.NewRows([]string{"COUNT(*)"}).AddRow(1))
			mock.ExpectQuery(sanitizeQuery(galeraMembersQuery)).WillReturnRows(
				sqlmock.NewRows([]string{"node_uuid", "cluster_uuid", "node_name", "node_incoming_address"}).
					AddRow("u1", "c1", "db-01", "10.0.0.1:3306").
					AddRow("u2", "c1", "db-02", "10.0.0.2:3306"))

			got := scrapeMariaDB(t, ScrapeGaleraMembers{}, inst)
			convey.Convey("Metrics comparison", t, func() {
				convey.So(got, convey.ShouldResemble, []MetricResult{
					{labels: labelMap{"state": "Synced"}, value: 1, metricType: dto.MetricType_GAUGE},
					{labels: labelMap{"node_uuid": "u1", "cluster_uuid": "c1", "node_name": "db-01", "node_incoming_address": "10.0.0.1:3306"}, value: 1, metricType: dto.MetricType_GAUGE},
					{labels: labelMap{"node_uuid": "u2", "cluster_uuid": "c1", "node_name": "db-02", "node_incoming_address": "10.0.0.2:3306"}, value: 1, metricType: dto.MetricType_GAUGE},
				})
			})
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("there were unfulfilled exceptions: %s", err)
			}
		})
	}
}

func TestScrapeGaleraMembersGalera3(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMySQL, "5.7.44")
	expectGaleraProvider(mock)
	mock.ExpectQuery(sanitizeQuery(galeraLocalStateQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"Variable_name", "Value"}).AddRow("wsrep_local_state_comment", "Donor/Desynced"))
	mock.ExpectQuery(sanitizeQuery(galeraMembersTableQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"COUNT(*)"}).AddRow(0))

	got := scrapeMariaDB(t, ScrapeGaleraMembers{}, inst)
	convey.Convey("Only the local state", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: labelMap{"state": "Donor/Desynced"}, value: 1, metricType: dto.MetricType_GAUGE},
		})
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

// A failing member query must not cost the local state sample.
func TestScrapeGaleraMembersQueryError(t *testing.T) {
	inst, mock := newMariaDBTestInstance(t, FlavorMySQL, "8.0.42")
	expectGaleraProvider(mock)
	mock.ExpectQuery(sanitizeQuery(galeraLocalStateQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"Variable_name", "Value"}).AddRow("wsrep_local_state_comment", "Synced"))
	mock.ExpectQuery(sanitizeQuery(galeraMembersTableQuery)).WillReturnRows(
		sqlmock.NewRows([]string{"COUNT(*)"}).AddRow(1))
	mock.ExpectQuery(sanitizeQuery(galeraMembersQuery)).WillReturnError(errors.New("SELECT command denied"))

	ch := make(chan prometheus.Metric)
	var scrapeErr error
	go func() {
		scrapeErr = ScrapeGaleraMembers{}.Scrape(context.Background(), inst, ch, promslog.NewNopLogger())
		close(ch)
	}()
	var got []MetricResult
	for m := range ch {
		got = append(got, readMetric(m))
	}
	convey.Convey("Local state kept, error returned", t, func() {
		convey.So(got, convey.ShouldResemble, []MetricResult{
			{labels: labelMap{"state": "Synced"}, value: 1, metricType: dto.MetricType_GAUGE},
		})
		convey.So(scrapeErr, convey.ShouldNotBeNil)
	})
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}

func TestScrapeGaleraMembersNotInUse(t *testing.T) {
	for name, tc := range map[string]struct {
		flavor, version string
		rows            *sqlmock.Rows
	}{
		// MySQL and Percona Server have no wsrep_provider variable.
		"no Galera support": {FlavorMySQL, "8.4.0", sqlmock.NewRows([]string{"Variable_name", "Value"})},
		"no provider":       {FlavorMariaDB, "11.4.0", sqlmock.NewRows([]string{"Variable_name", "Value"}).AddRow("wsrep_provider", "none")},
	} {
		t.Run(name, func(t *testing.T) {
			inst, mock := newMariaDBTestInstance(t, tc.flavor, tc.version)
			mock.ExpectQuery(sanitizeQuery(galeraProviderQuery)).WillReturnRows(tc.rows)
			if got := scrapeMariaDB(t, ScrapeGaleraMembers{}, inst); len(got) != 0 {
				t.Errorf("expected no metrics, got %v", got)
			}
			if err := mock.ExpectationsWereMet(); err != nil {
				t.Errorf("there were unfulfilled exceptions: %s", err)
			}
		})
	}
}
