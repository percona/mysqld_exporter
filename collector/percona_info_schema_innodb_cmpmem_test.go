// Copyright 2018 The Prometheus Authors, 2023 Percona LLC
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
	"github.com/go-sql-driver/mysql"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"
)

// TestPScrapeInnodbCmpMemRowsErr checks that an error raised while reading the result set
// (e.g. MySQL 8.4 ERROR 1227 without the PROCESS privilege) is returned by
// Scrape instead of being silently reported as success.
func TestPScrapeInnodbCmpMemRowsErr(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("error opening a stub database connection: %s", err)
	}
	defer db.Close()
	inst := &instance{db: db}

	rowErr := &mysql.MySQLError{Number: 1227, Message: "Access denied; you need (at least one of) the PROCESS privilege(s) for this operation"}
	columns := []string{"page_size", "buffer_pool", "pages_used", "pages_free", "relocation_ops", "relocation_time"}
	rows := sqlmock.NewRows(columns).
		AddRow("1024", "0", 30, 40, 50, 6000).
		RowError(0, rowErr)
	mock.ExpectQuery(sanitizeQuery(pInnodbCmpMemQuery)).WillReturnRows(rows)

	ch := make(chan prometheus.Metric, 100)
	err = (PScrapeInnodbCmpMem{}).Scrape(context.Background(), inst, ch, promslog.NewNopLogger())
	close(ch)
	if !errors.Is(err, rowErr) {
		t.Errorf("expected Scrape to return the row error %v, got %v", rowErr, err)
	}
	if n := len(ch); n != 0 {
		t.Errorf("expected no metrics, got %d", n)
	}

	// Ensure all SQL queries were executed
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("there were unfulfilled exceptions: %s", err)
	}
}
