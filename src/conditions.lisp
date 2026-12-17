(in-package #:mysql-protocol)

(define-condition mysql-error (error)
  ((message :initarg :message :initform nil :reader mysql-error-message))
  (:report (lambda (c s)
             (format s "MySQL error~@[: ~a~]" (mysql-error-message c))))
  (:documentation "Root of every mysql-protocol condition."))

(define-condition mysql-connection-error (mysql-error)
  ((cause :initarg :cause :initform nil :reader mysql-connection-error-cause))
  (:report (lambda (c s)
             (format s "MySQL connection error~@[: ~a~]~@[ (~a)~]"
                     (mysql-error-message c)
                     (mysql-connection-error-cause c))))
  (:documentation "Transport failure: refused / reset socket, timeout, TLS. The
connection is closed when this is signalled."))

(define-condition mysql-protocol-error (mysql-error)
  ((cause :initarg :cause :initform nil :reader mysql-protocol-error-cause))
  (:report (lambda (c s)
             (format s "MySQL protocol error~@[: ~a~]~@[ (~a)~]"
                     (mysql-error-message c)
                     (mysql-protocol-error-cause c))))
  (:documentation "A packet the client cannot parse or decode (CAUSE: the
underlying condition, e.g. invalid UTF-8 or a *JSON-DECODER* error), or an
unsupported feature (LOCAL INFILE). The connection is closed."))

(define-condition mysql-auth-error (mysql-error) ()
  (:documentation "Client-side authentication failure (e.g. caching_sha2_password
full auth on a plain connection). Server-side denials are MYSQL-SERVER-ERROR
code 1045."))

(define-condition mysql-server-error (mysql-error)
  ((code :initarg :code :initform nil :reader mysql-server-error-code)
   (sqlstate :initarg :sqlstate :initform nil :reader mysql-server-error-sqlstate))
  (:report (lambda (c s)
             (format s "MySQL ~@[~d~]~@[ (~a)~]: ~a"
                     (mysql-server-error-code c)
                     (mysql-server-error-sqlstate c)
                     (mysql-error-message c))))
  (:documentation "An ERR packet from the server. CODE is the server error number,
SQLSTATE the five-character state. The connection stays usable."))
