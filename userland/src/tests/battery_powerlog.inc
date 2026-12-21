/* Read-only PowerLog coverage, not an estimate of per-application energy or screen time.
 * Report only schema names, counts and differences: no container paths or event payloads.
 * Missing timestamps, a single reading and two identical readings are different states. */
#include <math.h>
#include <sqlite3.h>
#include <stdio.h>

static int
powerlog_table(sqlite3 *db, const char *name, int timed, unsigned *spans)
{
	/* Quote identifiers without a fixed name limit. NULL/text/blob values are not samples.
	 * Subtract in SQLite so adjacent 64-bit integer timestamps remain distinguishable. */
	char *sql = timed ? sqlite3_mprintf(
	    "SELECT count(*), count(t), max(t) - min(t) FROM "
	    "(SELECT CASE WHEN typeof(timestamp) IN ('integer','real') THEN timestamp END AS t FROM \"%w\")", name)
	    : sqlite3_mprintf("SELECT count(*) FROM \"%w\"", name);
	if (sql == NULL) {
		return SQLITE_NOMEM;
	}
	sqlite3_stmt *query = NULL;
	int rc = sqlite3_prepare_v2(db, sql, -1, &query, NULL);
	sqlite3_free(sql);
	if (rc != SQLITE_OK) {
		return rc;
	}
	rc = sqlite3_step(query);
	if (rc == SQLITE_ROW) {
		sqlite3_int64 rows = sqlite3_column_int64(query, 0);
		sqlite3_int64 samples = timed ? sqlite3_column_int64(query, 1) : 0;
		if (rows != 0) {
			printf("battery_test: powerlog %s rows=%lld", name, (long long)rows);
			if (!timed) {
				printf(" span=n/a (no timestamp column)\n");
			} else if (samples < 2) {
				printf(" numeric=%lld span=n/a (too few timestamps)\n", (long long)samples);
			} else {
				int type = sqlite3_column_type(query, 2);
				double delta = sqlite3_column_double(query, 2);
				printf(" numeric=%lld", (long long)samples);
				if (type != SQLITE_NULL && isfinite(delta) && delta >= 0) {
					printf(" span=%.12g (timestamp units)\n", delta);
					/* Repeated timestamps give no observed time window. */
					if (delta > 0) {
						(*spans)++;
					}
				} else {
					printf(" span=n/a (invalid interval)\n");
				}
			}
		}
		rc = sqlite3_step(query);
	}
	int done = sqlite3_finalize(query);
	return rc == SQLITE_DONE ? done : rc;
}

static int
powerlog_report(const char *path)
{
	/* Inspect the schema explicitly; don't misinterpret a read error as an absent column. */
	static const char tables_sql[] =
	    "SELECT m.name, EXISTS(SELECT 1 FROM pragma_table_info(m.name) AS c "
	    "WHERE c.name='timestamp' COLLATE NOCASE) FROM sqlite_master AS m "
	    "WHERE m.type='table' AND m.name NOT GLOB 'sqlite_*' ORDER BY m.name";
	sqlite3 *db = NULL;
	sqlite3_stmt *tables = NULL;
	unsigned spans = 0;
	int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL);
	if (rc == SQLITE_OK) {
		rc = sqlite3_busy_timeout(db, 2000);
	}
	if (rc == SQLITE_OK) {
		rc = sqlite3_prepare_v2(db, tables_sql, -1, &tables, NULL);
	}
	while (rc == SQLITE_OK && (rc = sqlite3_step(tables)) == SQLITE_ROW) {
		const char *name = (const char *)sqlite3_column_text(tables, 0);
		rc = name == NULL ? SQLITE_NOMEM : powerlog_table(db, name, sqlite3_column_int(tables, 1), &spans);
	}
	int done = sqlite3_finalize(tables);
	int closed = sqlite3_close(db);
	if (rc != SQLITE_DONE || done != SQLITE_OK || closed != SQLITE_OK) {
		printf("battery_test: incomplete power log (SQLite %d/%d/%d)\n", rc, done, closed);
		return 1;
	}
	if (!spans) {
		printf("battery_test: no usable timestamp interval in the power log\n");
		return 2;
	}
	return 0;
}
