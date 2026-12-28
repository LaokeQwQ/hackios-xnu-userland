#!/usr/bin/env python3
"""Compile the read-only PowerLog summarizer and run it only on synthetic databases."""
import os
from pathlib import Path
import shlex
import shutil
import sqlite3
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / "userland/src/tests"
DRIVER = """
#include "battery_powerlog.inc"
int main(int argc, char **argv) {
    if (argc != 2) return 3;
    return powerlog_report(argv[1]);
}
"""


def build(binary):
    cc = shlex.split(os.environ.get("CC", "gcc" if os.name == "nt" else "cc"))
    if not cc or not shutil.which(cc[0]):
        skip("C compiler unavailable")
    libs = shlex.split(os.environ.get("SQLITE_LIBS", "-lsqlite3"))
    # With a named source Clang does not need a trailing "-x none", which
    # is an unused option under -Werror when the remaining inputs are -l flags.
    source = binary.with_suffix(".c")
    source.write_text(DRIVER, encoding="utf-8")
    command = [*cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(SOURCE),
               "-o", str(binary), str(source), *libs]
    build = subprocess.run(command, text=True, errors="replace", stderr=subprocess.PIPE)
    if build.returncode:
        if any(msg in build.stderr for msg in ("sqlite3.h: No such file", "'sqlite3.h' file not found",
                                               "cannot find -lsqlite3", "library not found for -lsqlite3")):
            skip("SQLite development files unavailable")
        raise RuntimeError(build.stderr)


def skip(reason):
    print(f"SKIP: {reason}")
    raise SystemExit(77)


def check(binary, db_file, status, *expected):
    before = db_file.read_bytes() if db_file.exists() else None
    p = subprocess.run([binary, db_file], capture_output=True, text=True, timeout=15)
    assert p.returncode == status and not p.stderr, (p.returncode, p.stdout, p.stderr)
    assert "SYNTHETIC_DB" not in p.stdout and "PRIVATE_VALUE" not in p.stdout, p.stdout
    for phrase in expected:
        assert phrase in p.stdout, (phrase, p.stdout)
    after = db_file.read_bytes() if db_file.exists() else None
    assert before == after
    return p.stdout


def load(db_file, sql):
    db = sqlite3.connect(db_file)
    try:
        db.executescript(sql)
    finally:
        db.close()


def main():
    with tempfile.TemporaryDirectory(prefix="battery-stats-") as tmp:
        binary, db_file = Path(tmp) / ("summary.exe" if os.name == "nt" else "summary"), Path(tmp) / "SYNTHETIC_DB"
        build(binary)
        check(binary, db_file, 1, "incomplete power log")
        corrupt = Path(tmp) / "SYNTHETIC_DB_corrupt"
        corrupt.write_bytes(b"not a sqlite database" * 16)
        check(binary, corrupt, 1, "incomplete power log")
        load(db_file, "CREATE TABLE Empty(timestamp REAL);")
        check(binary, db_file, 2, "no usable timestamp interval")
        load(db_file, """
            CREATE TABLE NoClock(value TEXT);
            INSERT INTO NoClock VALUES('PRIVATE_VALUE');
            CREATE TABLE BadClock(timestamp);
            INSERT INTO BadClock VALUES(NULL),('12'),(x'1122');
            CREATE TABLE Single(timestamp REAL);
            INSERT INTO Single VALUES(11.5);
            CREATE TABLE Infinite(timestamp REAL);
            INSERT INTO Infinite VALUES(1e999),(5);
            CREATE TABLE Undefined(timestamp REAL);
            INSERT INTO Undefined VALUES(1e999),(1e999);
        """)
        no_time = check(binary, db_file, 2, "NoClock rows=1 span=n/a (no timestamp column)",
                        "BadClock rows=3 numeric=0 span=n/a", "Single rows=1 numeric=1 span=n/a",
                        "Infinite rows=2 numeric=2 span=n/a (invalid interval)",
                        "Undefined rows=2 numeric=2 span=n/a (invalid interval)")
        assert "span=0" not in no_time
        load(db_file, """
            CREATE TABLE Same(timeStamp INTEGER);
            INSERT INTO Same VALUES(2),(2);
        """)
        check(binary, db_file, 2, "Same rows=2 numeric=2 span=0 (timestamp units)",
              "no usable timestamp interval")
        load(db_file, "INSERT INTO Same VALUES(2),(NULL),('invalid');")
        check(binary, db_file, 2, "Same rows=5 numeric=3 span=0 (timestamp units)",
              "no usable timestamp interval")
        load(db_file, """
            CREATE TABLE PLAccountingOperator(ID INTEGER PRIMARY KEY, timestamp, App TEXT);
            INSERT INTO PLAccountingOperator(timestamp, App)
                VALUES(101.125, 'PRIVATE_VALUE'),(101, 'PRIVATE_VALUE'),(NULL, 'PRIVATE_VALUE'),
                      ('not-numeric', 'PRIVATE_VALUE');
            CREATE TABLE "Quoted""Clock"(timestamp INTEGER);
            INSERT INTO "Quoted""Clock" VALUES(9007199254740992),(9007199254740993);
        """)
        check(binary, db_file, 0, "Same rows=5 numeric=3 span=0 (timestamp units)",
              "PLAccountingOperator rows=4 numeric=2 span=0.125 (timestamp units)",
              'Quoted"Clock rows=2 numeric=2 span=1 (timestamp units)')
    print("PowerLog: read-only coverage, missing/invalid/zero intervals, fractional and 64-bit clocks passed")


if __name__ == "__main__":
    main()
