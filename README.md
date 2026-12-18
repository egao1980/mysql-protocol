# mysql-protocol

Pure-Lisp MySQL / MariaDB client for [cl-stack](https://github.com/egao1980/cl-stack). Nick: `stack-mysql`.

No libmysqlclient / libmariadb: the same code runs on Linux, macOS and Windows. Sockets come from `io-socket`, TLS from `cl-stack-ssl`, SHA-1 / SHA-256 from `crypto-protocol`.

- Handshake v10, `HandshakeResponse41`, auth switch
- `caching_sha2_password` (fast path; full auth over TLS, or RSA-OAEP on a plain connection) and `mysql_native_password`
- TLS: `:preferred` (default, like the mysql CLI), `t` / `:required`, `nil`
- Text protocol (`query`) and binary protocol (`prepare` / `execute-statement`)
- Multi-result sets (`CALL`), 16 MiB+ packets, `COM_PING`, `COM_RESET_CONNECTION`, `COM_INIT_DB`

The SQL layer is `sql-backend-mysql` in [sql-protocol](https://github.com/egao1980/sql-protocol); the dialect is [sql-query-mysql](https://github.com/egao1980/sql-query-mysql).

## Use

```lisp
(asdf:load-system "mysql-protocol")

(stack-mysql:with-connection (c :host "127.0.0.1" :user "app" :password "secret"
                                :database "app")
  (stack-mysql:query c "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, v DECIMAL(10,2))")
  (stack-mysql:execute c "INSERT INTO t (v) VALUES (?)" '(12/5))   ; prepared, binary
  (stack-mysql:result-rows (stack-mysql:query c "SELECT * FROM t")))
;; ⇒ (#(1 12/5))
```

`execute` without params runs `query` (text protocol); with params it prepares, executes and closes. Both return `(values result more-results)`. A `mysql-result` has `result-columns`, `result-rows` (simple-vectors), `result-affected-rows`, `result-last-insert-id`, `result-warnings`.

`connect` keys: `:host :port :user :password :database :tls :tls-verify :tls-ca-file :connect-timeout :read-timeout :time-zone :server-public-key :get-server-public-key :allow-cleartext-password`.

TLS: `:tls-verify :auto` (default) checks the server certificate and host name against the OS trust store, except for loopback hosts; `:required` always checks both; `:verify-ca` checks the chain only, not the host name (libmysqlclient `VERIFY_CA`); `:tls-ca-file` gives your own CA (PEM) for self-signed servers; `:tls-verify nil` turns the check off.

MySQL's auto-generated server certificate names no host, so `:required` fails its name check. Connect to it with its own CA and `:verify-ca`:

```lisp
(mysql-protocol:connect :host "10.0.0.5" :user "app" :password pw :tls :required
                        :tls-verify :verify-ca :tls-ca-file "/var/lib/mysql/ca.pem")
```

`:verify-ca` trusts every certificate that CA issued, for any host. That fits the server's own CA (it signs only that server); never use it with the OS trust store, where any public certificate would pass. `:tls :preferred` still falls back to plain TCP when the server has no TLS: use `:tls :required` where that matters.

TLS goes through `cl-stack-ssl:make-tls-client-stream`. A failed handshake is a `mysql-connection-error` whose `cause` is a `cl-stack-ssl:tls-error` (`ssl-verify-error` for a refused certificate, `tls-handshake-error` for the rest).

In 0.5.1 TLS keeps the same deadline stream as plain TCP. On SBCL, CCL and ECL a stalled TLS operation closes the connection. `mysql-connection-error-cause` carries the original `io-socket:io-read-timeout` or `io-socket:io-write-timeout`.

Changed in 0.5.0:

- `:tls-verify :verify-ca`: chain only (cl-stack-ssl 3.5.9.20 `:verify :chain`). An unknown `:tls-verify` value is a `type-error` before any I/O.
- Over TLS, `:connect-timeout` and `:read-timeout` now bound every read and write after the TLS handshake too (login, each command and reply), as on plain TCP. Before, a server that went silent after the TLS upgrade hung the call.

Changed in 0.4.1:

- A host given as an IP address (not loopback) is now checked against the certificate's IP entries. Before, only the chain was checked. A certificate without that IP now fails with `ssl-verify-error`. This hits MySQL's auto-generated server certificate, which names no host: with its `ca.pem` and an IP host, `:tls-verify :required` worked in 0.4.0 and fails now. `:tls-verify nil` connects (no check at all); since 0.5.0, `:tls-verify :verify-ca` with the `ca.pem` checks the chain.
- `:tls-ca-file` now keeps the stack TLS defaults (TLS 1.2 floor, ECDHE + AEAD suites). Before, it used a bare OpenSSL context. A server with only older protocols or RSA key exchange is refused; there is no option to allow it.

`mysql_clear_password` (PAM, LDAP) sends the password as is: only over TLS and only with `:allow-cleartext-password t`, else `mysql-auth-error` before the password is written.

## Values

| MySQL | Lisp |
|-------|------|
| TINYINT … BIGINT (signed / UNSIGNED), YEAR | integer |
| DECIMAL | exact rational (`1.50` → `3/2`) |
| FLOAT / DOUBLE | single-float / double-float |
| DATE / DATETIME / TIME | `stack-datetime` date / moment / duration |
| TIMESTAMP | zoned-moment at the session offset (`:time-zone`, default `+00:00`); moment if `:time-zone nil` |
| zero or invalid dates (`0000-00-00`, `2024-00-15`, `2024-02-30`) | the text |
| BIT | non-negative integer |
| CHAR / VARCHAR / TEXT / ENUM / SET | string |
| JSON | string, or `(funcall *json-decoder* text)` |
| BINARY / VARBINARY / BLOB / GEOMETRY | octet vector |
| NULL | NIL |

Parameters: integer (up to unsigned 64-bit), ratio (DECIMAL), float, string, octet vector, `stack-datetime` date / moment / duration; zoned-moments and instants are sent at the session offset. NIL is NULL, T is 1.

## Conditions

`mysql-error` → `mysql-server-error` (code, sqlstate; connection stays usable), `mysql-connection-error` (cause; connection closed), `mysql-auth-error`, `mysql-protocol-error` (cause, e.g. a value that does not decode; connection closed). Any exit that leaves a reply unread (error, timeout, throw) closes the connection; an ERR packet does not. `connect` offers `retry`.

## Limits

- `caching_sha2_password` full auth on a plain connection encrypts the password to the server's RSA key: pass `:server-public-key` (PEM), or `:get-server-public-key t` to fetch it (unauthenticated, like the mysql CLI's `--get-server-public-key`). Without either: `mysql-auth-error`.
- Results are buffered (like PyMySQL's default cursor). No `LOAD DATA LOCAL INFILE`.

## Tests and parity

```sh
cl-repo test                                   # offline codecs; live tests skip
MYSQL_TEST_PORT=3306 MYSQL_TEST_PASSWORD=... cl-repo test
```

Live tests read `MYSQL_TEST_HOST/PORT/USER/PASSWORD/DATABASE` (default `127.0.0.1:3306`, root, `cltest`); `MYSQL_TEST_SHA2_USER/PASSWORD` adds the caching_sha2 cold/warm cache test; `MYSQL_TEST_REQUIRED=1` turns skips into failures.

`parity/gen_pymysql.py` freezes PyMySQL's values for the same SQL (`uv run --with pymysql python parity/gen_pymysql.py --port … > parity/pymysql-mysql.sexp`). The parity test runs each case through both the text and the binary protocol: 226 of 226 values agree on MySQL 26.10 and on MariaDB 13.1 (PyMySQL 2.2.8). BIT is an integer here, bytes in PyMySQL; the test compares them as numbers.

## License

MIT
