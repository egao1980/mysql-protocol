(in-package #:mysql-protocol/tests)

;;; Against a live MySQL / MariaDB (skipped without one; MYSQL_TEST_* env).

(deftest live-connect-and-ping
  (with-live (c)
    (ok (connection-open-p c))
    (ok (stringp (connection-server-version c)))
    (ok (ping c))
    (ok (eql 0 (connection-time-zone-offset c)))
    (ok (equal '((1 "a")) (rows (query c "SELECT 1, 'a'"))))))

(deftest live-tls-modes
  (with-live (c :tls nil)
    (ng (connection-tls-p c)))
  (with-live (probe)
    (if (not (connection-tls-p probe))
        (skip "server offers no TLS")
        (with-live (c :tls t)
          (ok (connection-tls-p c))
          (ok (equal '((2)) (rows (query c "SELECT 1 + 1"))))))))

(deftest live-bad-password
  (let ((e (handler-case (connect :host (%env "MYSQL_TEST_HOST" "127.0.0.1")
                                  :port (parse-integer (%env "MYSQL_TEST_PORT" "3306"))
                                  :user "root" :password "definitely-wrong" :tls :preferred
                                  :connect-timeout 3)
             (mysql-error (e) e))))
    (cond ((typep e 'mysql-connection-error) (%no-server "skipped"))
          (t (ok (typep e 'mysql-server-error))
             (ok (eql 1045 (mysql-server-error-code e)))))))

(deftest live-prepared-and-types
  (with-live (c)
    (query c "DROP TABLE IF EXISTS lt")
    (query c "CREATE TABLE lt (id INT AUTO_INCREMENT PRIMARY KEY, u BIGINT UNSIGNED,
                d DECIMAL(12,3), f DOUBLE, s VARCHAR(20), b BLOB, t DATETIME(6), n INT)")
    (let ((r (execute c "INSERT INTO lt (u, d, f, s, b, t, n) VALUES (?, ?, ?, ?, ?, ?, ?)"
                      (list (1- (expt 2 64)) 1234567/1000 0.5d0 "ünï"
                            (coerce #(0 1 255) '(vector (unsigned-byte 8)))
                            (stack-datetime:make-moment
                             (stack-datetime:make-date 2026 12 8)
                             (stack-datetime:make-time-of-day 1 2 3 456789000))
                            nil))))
      (ok (= 1 (result-affected-rows r)))
      (ok (= 1 (result-last-insert-id r))))
    (dolist (via '(:text :binary))
      (let* ((sql "SELECT u, d, f, s, b, t, n FROM lt")
             (row (first (rows (if (eq via :text)
                                   (query c sql)
                                   (execute c (concatenate 'string sql " WHERE id = ?") '(1)))))))
        (ok (eql (1- (expt 2 64)) (first row)) (string via))
        (ok (eql 1234567/1000 (second row)))
        (ok (eql 0.5d0 (third row)))
        (ok (equal "ünï" (fourth row)))
        (ok (equalp #(0 1 255) (fifth row)))
        (ok (= 456789000 (stack-datetime:time-of-day-nano
                          (stack-datetime:moment-time (sixth row)))))
        (ok (null (seventh row)))))
    (query c "DROP TABLE lt")))

(deftest live-reusable-statement
  (with-live (c)
    (let ((st (prepare c "SELECT ? + 1 AS x")))
      (unwind-protect
           (progn
             (ok (= 1 (statement-param-count st)))
             (ok (equal '((2)) (rows (execute-statement st '(1)))))
             (ok (equal '((11)) (rows (execute-statement st '(10)))))
             (ok (signals (execute-statement st '()) 'mysql-error)))
        (close-statement st)))))

(deftest live-server-error-keeps-connection
  (with-live (c)
    (let ((e (handler-case (query c "SELECT * FROM no_such_table_xyz")
               (mysql-server-error (e) e))))
      (ok (eql 1146 (mysql-server-error-code e)))
      (ok (equal "42S02" (mysql-server-error-sqlstate e))))
    (ok (ping c))))

(deftest live-transactions
  (with-live (c)
    (query c "DROP TABLE IF EXISTS tx")
    (query c "CREATE TABLE tx (v INT) ENGINE=InnoDB")
    (query c "START TRANSACTION")
    (ok (in-transaction-p c))
    (query c "INSERT INTO tx VALUES (1)")
    (query c "ROLLBACK")
    (ng (in-transaction-p c))
    (ok (equal '((0)) (rows (query c "SELECT COUNT(*) FROM tx"))))
    (query c "DROP TABLE tx")))

(deftest live-multi-results
  (with-live (c)
    (query c "DROP PROCEDURE IF EXISTS two_sets")
    (query c "CREATE PROCEDURE two_sets() BEGIN SELECT 1 AS a; SELECT 2 AS b; END")
    (multiple-value-bind (first more) (query c "CALL two_sets()")
      (ok (equal '((1)) (rows first)))
      (ok (equal '((2)) (rows (first more))))
      (ok (= 2 (length more)) "two sets + the CALL's OK"))
    (ok (ping c))
    (query c "DROP PROCEDURE two_sets")))

(deftest live-large-packet
  (with-live (c)
    (let* ((n (* 17 1024 1024))
           (row (first (rows (query c (format nil "SELECT REPEAT('x', ~d) AS s" n))))))
      (if (null (first row))
          (skip "max_allowed_packet below 17 MiB")
          (ok (= n (length (first row))))))))

(deftest live-reset-and-use
  (with-live (c)
    (query c "SET @v = 5")
    (reset-connection c)
    (ok (equal '((nil)) (rows (query c "SELECT @v"))))
    (ok (eql 0 (connection-time-zone-offset c)))
    (ok (use-database c (%env "MYSQL_TEST_DATABASE" "cltest")))))

(deftest live-closed-connection-signals
  (let ((c (%live-connection)))
    (if (null c)
        (%no-server "skipped")
        (progn
          (disconnect c)
          (ng (connection-open-p c))
          (ok (signals (query c "SELECT 1") 'mysql-connection-error))))))

(deftest live-caching-sha2-user
  ;; MYSQL_TEST_SHA2_USER / _PASSWORD: a caching_sha2_password account.
  ;; Cold cache (FLUSH PRIVILEGES): a plain connection does full auth, which
  ;; needs the server's RSA key (given, or asked for); over TLS it sends the
  ;; password in the TLS stream. A warm cache takes the fast path.
  (let ((user (%env "MYSQL_TEST_SHA2_USER" nil))
        (password (%env "MYSQL_TEST_SHA2_PASSWORD" "")))
    (if (null user)
        (skip "MYSQL_TEST_SHA2_USER not set")
        (flet ((cold () (with-live (root) (query root "FLUSH PRIVILEGES")))
               (plain (&rest keys)
                 (apply #'connect :host (%env "MYSQL_TEST_HOST" "127.0.0.1")
                                  :port (parse-integer (%env "MYSQL_TEST_PORT" "3306"))
                                  :user user :password password :tls nil keys)))
          (cold)
          (ok (signals (plain) 'mysql-auth-error) "no key, no TLS: refused")
          (cold)
          (let ((c (plain :get-server-public-key t)))
            (unwind-protect
                 (progn (ng (connection-tls-p c))
                   (ok (ping c) "RSA full auth, key from the server"))
              (disconnect c)))
          (let ((pem (with-live (root)
                       (second (first (rows (query root "SHOW STATUS LIKE 'Caching_sha2_password_rsa_public_key'"))))))
                (wrong (copy-seq password)))
            (ok (search "BEGIN PUBLIC KEY" pem))
            (cold)
            (let ((c (plain :server-public-key pem)))
              (unwind-protect (ok (ping c) "RSA full auth, pinned key")
                (disconnect c)))
            (cold)
            (setf (char wrong 0) (if (char= (char wrong 0) #\x) #\y #\x))
            (ok (signals (connect :host (%env "MYSQL_TEST_HOST" "127.0.0.1")
                                  :port (parse-integer (%env "MYSQL_TEST_PORT" "3306"))
                                  :user user :password wrong :tls nil :server-public-key pem)
                  'mysql-error)
                "wrong password over RSA: refused"))
          (cold)
          (with-live (c :user user :password password :tls t)
            (ok (equal "caching_sha2_password" (connection-auth-plugin c))))
          (with-live (c :user user :password password :tls nil)
            (ng (connection-tls-p c))
            (ok (ping c)))))))

(deftest live-tls-verify
  ;; The CI server's certificate is self-signed (auto-generated) and names no
  ;; host: verifying against the OS trust store fails on the chain; against
  ;; its own CA (MYSQL_TEST_CA_FILE) the chain passes and 127.0.0.1, an IP
  ;; literal, is checked against the certificate's IP entries, so :required
  ;; fails on the name (0.4.1) and :verify-ca, chain only, connects (0.5.0).
  (with-live (probe)
    (if (not (connection-tls-p probe))
        (skip "server offers no TLS")
        (flet ((cause (&rest keys)
                 (handler-case (progn (disconnect (apply #'connect (apply #'live-args keys))) nil)
                   (mysql-connection-error (e) (mysql-connection-error-cause e)))))
          (ok (typep (cause :tls t :tls-verify :required) 'cl-stack-ssl:ssl-verify-error)
              "self-signed: refused")
          (let ((ca (%env "MYSQL_TEST_CA_FILE" nil)))
            (if (null ca)
                (skip "MYSQL_TEST_CA_FILE not set")
                (let ((e (cause :tls t :tls-verify :required :tls-ca-file ca)))
                  (ok (typep e 'cl-stack-ssl:ssl-verify-error)
                      "its own CA: the chain passes, the IP host is not named")
                  (ok (and (typep e 'cl-stack-ssl:tls-error)
                           (search "does not name" (cl-stack-ssl:tls-error-reason e))))
                  (ok (null (cause :tls t :tls-verify :verify-ca :tls-ca-file ca))
                      ":verify-ca with its own CA: connects (chain only, #13)")
                  (ok (typep (cause :tls t :tls-verify :verify-ca) 'cl-stack-ssl:ssl-verify-error)
                      ":verify-ca, OS trust store: self-signed refused"))))
          (with-live (c :tls t :tls-verify nil)
            (ok (connection-tls-p c) ":tls-verify nil connects"))))))
