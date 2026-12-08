"""Freeze PyMySQL's view of a set of queries as a Lisp fixture.

  uv run --with pymysql python parity/gen_pymysql.py \
      --host 127.0.0.1 --port 3306 --user root --password '' \
      --database cltest > parity/pymysql-mysql.sexp

Each value is written as (KIND TEXT): int, decimal (exact n/d), float
(repr), str, bytes (hex), datetime / date (isoformat), timedelta (total
microseconds), none. tests/parity-test.lisp runs the same SQL through
mysql-protocol (text and binary protocol) and compares.
"""
import argparse
import datetime
import decimal
import fractions

import pymysql

SETUP = [
    "DROP TABLE IF EXISTS parity_types",
    """CREATE TABLE parity_types (
         id INT PRIMARY KEY AUTO_INCREMENT,
         ti TINYINT, si SMALLINT, mi MEDIUMINT, i INT, bi BIGINT,
         ubi BIGINT UNSIGNED, uti TINYINT UNSIGNED,
         dec1 DECIMAL(10,2), dec2 DECIMAL(30,10), dec0 DECIMAL(20,0),
         f FLOAT, d DOUBLE,
         dt DATETIME, dt6 DATETIME(6), ts TIMESTAMP NULL, ts3 TIMESTAMP(3) NULL,
         da DATE, tm TIME, tm6 TIME(6), yr YEAR,
         c CHAR(5), vc VARCHAR(50), tx TEXT,
         bn BINARY(4), vb VARBINARY(10), bl BLOB,
         b1 BIT(1), b12 BIT(12),
         en ENUM('a','b','c'), st SET('x','y','z'),
         js JSON,
         n INT NULL
       ) DEFAULT CHARSET=utf8mb4""",
    """INSERT INTO parity_types
         (ti, si, mi, i, bi, ubi, uti, dec1, dec2, dec0, f, d, dt, dt6, ts, ts3,
          da, tm, tm6, yr, c, vc, tx, bn, vb, bl, b1, b12, en, st, js, n)
       VALUES
         (-128, -32768, -8388608, -2147483648, -9223372036854775808,
          18446744073709551615, 255, -12.34, 12345678901234567890.0123456789, 12345678901234567890,
          1.1, 2.718281828459045, '2026-12-08 10:11:12', '2026-12-08 10:11:12.123456',
          '2026-12-08 10:11:12', '2026-12-08 10:11:12.345', '2026-02-28', '-838:59:59',
          '12:34:56.789012', 2026, 'ab', 'héllo wörld ✓', 'long text 🐬',
          X'00FF1020', X'DEADBEEF', X'000102', b'1', b'101010101010',
          'b', 'x,z', '{"a": [1, 2.5, null], "b": "ü"}', NULL),
         (127, 32767, 8388607, 2147483647, 9223372036854775807, 0, 0,
          0.00, -0.0000000001, 0, -3.25e38, 1e-300, '1000-01-01 00:00:00',
          '9999-12-31 23:59:59.999999', '1970-01-01 00:00:01', NULL, '9999-12-31',
          '838:59:59', '00:00:00', 1901, '', '', '', X'00', X'', X'', b'0', b'0',
          'a', '', '[]', NULL)""",
]

CASES = [
    ("all-types", "SELECT * FROM parity_types ORDER BY id"),
    ("literals", "SELECT 1 AS one, -1 AS neg, 1.5 AS dc, 1e3 AS dbl, 'x' AS s, NULL AS n, "
                 "X'41' AS hex, b'101' AS bits, TRUE AS t"),
    ("functions", "SELECT CAST('2026-01-02' AS DATE) AS d, CAST('12:00:00' AS TIME) AS t, "
                  "CAST(1 AS UNSIGNED) AS u, CAST(-5 AS SIGNED) AS sg, CAST(3.14159 AS DECIMAL(10,3)) AS dc, "
                  "CONCAT('a', 'é') AS cat, LENGTH('é') AS len, CHAR_LENGTH('é') AS clen"),
    ("aggregates", "SELECT COUNT(*) AS c, SUM(i) AS s, AVG(ti) AS a, MAX(dt) AS mx, MIN(vc) AS mn "
                   "FROM parity_types"),
    ("json-ops", "SELECT JSON_EXTRACT(js, '$.a[1]') AS j1, JSON_UNQUOTE(JSON_EXTRACT(js, '$.b')) AS j2, "
                 "JSON_LENGTH(js) AS jl FROM parity_types WHERE id = 1"),
    ("empty", "SELECT id FROM parity_types WHERE id < 0"),
    ("timestamps", "SELECT ts, UNIX_TIMESTAMP(ts) AS u FROM parity_types ORDER BY id"),
]

DML = [
    ("insert", "INSERT INTO parity_types (i, vc) VALUES (7, 'new')"),
    ("update", "UPDATE parity_types SET vc = 'changed' WHERE i = 7"),
    ("update-noop", "UPDATE parity_types SET vc = 'changed' WHERE i = 7"),
    ("delete", "DELETE FROM parity_types WHERE i = 7"),
]


def lisp_str(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def value(v):
    if v is None:
        return "(none \"\")"
    if isinstance(v, bool):
        return f"(int \"{int(v)}\")"
    if isinstance(v, int):
        return f"(int \"{v}\")"
    if isinstance(v, decimal.Decimal):
        f = fractions.Fraction(v)
        return f"(decimal \"{f.numerator}/{f.denominator}\")"
    if isinstance(v, float):
        return f"(float \"{v!r}\")"
    if isinstance(v, str):
        return f"(str {lisp_str(v)})"
    if isinstance(v, (bytes, bytearray)):
        return f"(bytes \"{bytes(v).hex()}\")"
    if isinstance(v, datetime.datetime):
        return f"(datetime \"{v.isoformat()}\")"
    if isinstance(v, datetime.date):
        return f"(date \"{v.isoformat()}\")"
    if isinstance(v, datetime.timedelta):
        us = (v.days * 86400 + v.seconds) * 1_000_000 + v.microseconds
        return f"(timedelta \"{us}\")"
    raise TypeError(f"unhandled {type(v)}: {v!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3306)
    ap.add_argument("--user", default="root")
    ap.add_argument("--password", default="")
    ap.add_argument("--database", default="cltest")
    a = ap.parse_args()
    conn = pymysql.connect(host=a.host, port=a.port, user=a.user, password=a.password,
                           database=a.database, charset="utf8mb4", autocommit=True,
                           init_command="SET time_zone = '+00:00'")
    cur = conn.cursor()
    cur.execute("SELECT VERSION()")
    version = cur.fetchone()[0]
    out = [";; Generated by parity/gen_pymysql.py — do not edit.",
           f";; PyMySQL {pymysql.__version__}, server {version}",
           "(:server " + lisp_str(version),
           " :setup (" + "\n         ".join(lisp_str(s) for s in SETUP) + ")",
           " :cases ("]
    for s in SETUP:
        cur.execute(s)
    for name, sql in CASES:
        cur.execute(sql)
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall()
        out.append(f"  (:name {lisp_str(name)} :sql {lisp_str(sql)}")
        out.append("   :columns (" + " ".join(lisp_str(c) for c in cols) + ")")
        out.append("   :rows (")
        for r in rows:
            out.append("     (" + " ".join(value(v) for v in r) + ")")
        out.append("   ))")
    out.append(" )")
    out.append(" :dml (")
    for name, sql in DML:
        n = cur.execute(sql)
        out.append(f"  (:name {lisp_str(name)} :sql {lisp_str(sql)} :affected {n}"
                   f" :insert-id {cur.lastrowid or 0})")
    out.append(" ))")
    print("\n".join(out))


if __name__ == "__main__":
    main()
