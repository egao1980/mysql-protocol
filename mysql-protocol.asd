(defsystem "mysql-protocol"
  :version "0.5.1"
  :description "Pure-Lisp MySQL / MariaDB client: handshake, caching_sha2_password + mysql_native_password, TLS (cl-stack-ssl), text and binary protocol, prepared statements"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "io-socket" "0.12.0") "io-socket/tls"
               "usocket" (:version "cl-stack-ssl" "3.5.9.20")
               "bordeaux-threads"
               (:version "encoding-protocol" "0.3.0")
               (:version "crypto-protocol" "0.9.1")
               (:version "binary-protocol" "0.1.1")
               (:version "datetime-protocol" "0.6.0"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "wire")
               (:file "auth")
               (:file "types")
               (:file "connection")
               (:file "query"))
  :in-order-to ((test-op (test-op "mysql-protocol/tests"))))

(defsystem "mysql-protocol/tests"
  :depends-on ("mysql-protocol" (:version "rove" "0.15.1") (:version "rove-fixtures" "0.1.2"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "codec-test")
               (:file "live-test")
               (:file "parity-test")
               (:file "fake-server-test")
               (:file "tls-test")
               (:file "hygiene-test")
               (:module "certs" :components ((:static-file "server.crt") (:static-file "server.key")
                                             (:static-file "other-host.crt") (:static-file "other-host.key")))
               (:static-file "parity/pymysql.sexp"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
