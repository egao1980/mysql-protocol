(defpackage #:mysql-protocol/tests
  (:use #:cl #:rove #:mysql-protocol))

(in-package #:mysql-protocol/tests)

(defun %env (name default)
  (let ((v (uiop:getenv name)))
    (if (and v (plusp (length v))) v default)))

(defun live-args (&rest overrides)
  "CONNECT args for the test server: MYSQL_TEST_HOST / _PORT / _USER /
_PASSWORD / _DATABASE (default 127.0.0.1:3306 root, no password, cltest)."
  (append overrides
          (list :host (%env "MYSQL_TEST_HOST" "127.0.0.1")
                :port (parse-integer (%env "MYSQL_TEST_PORT" "3306"))
                :user (%env "MYSQL_TEST_USER" "root")
                :password (%env "MYSQL_TEST_PASSWORD" "")
                :database (%env "MYSQL_TEST_DATABASE" "cltest")
                :connect-timeout 3)))

(defun %live-connection (&rest overrides)
  (handler-case (apply #'connect (apply #'live-args overrides))
    (mysql-connection-error () nil)))

(defun %no-server (what)
  "Skip WHAT, or fail it when MYSQL_TEST_REQUIRED is set (CI with a server)."
  (let ((text (format nil "no MySQL on ~a:~a: ~a" (%env "MYSQL_TEST_HOST" "127.0.0.1")
                      (%env "MYSQL_TEST_PORT" "3306") what)))
    (if (uiop:getenv "MYSQL_TEST_REQUIRED")
        (fail text)
        (skip text))))

(defmacro with-live ((var &rest overrides) &body body)
  `(let ((,var (%live-connection ,@overrides)))
     (if (null ,var)
         (%no-server "skipped")
         (unwind-protect (progn ,@body)
           (disconnect ,var)))))

(defun rows (result) (mapcar (lambda (r) (coerce r 'list)) (result-rows result)))
