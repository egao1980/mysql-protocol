(in-package #:mysql-protocol/tests)

;;; TLS upgrade (#12) against the loopback fake server: HandshakeV10 with
;;; CLIENT_SSL, the SSLRequest, then a cl+ssl server on the same socket.
;;; tests/certs: server.crt (CN and SAN localhost, SAN IP 127.0.0.1;
;;; cl-stack-ssl's test certificate) and other-host.crt (SAN DNS
;;; db.example.org only), both self-signed, each its own CA file.

(defun %cert (name)
  (namestring (asdf:system-relative-pathname "mysql-protocol" (format nil "tests/certs/~a" name))))

(defun %raw (s)
  (or (io-socket:deadline-stream-fd s)
      (usocket:socket-stream (io-socket:deadline-stream-socket s))))

(defun %tls-greeting ()
  (%greeting "mysql_native_password"
             :caps (logior mysql-protocol::+client-long-password+
                           mysql-protocol::+client-protocol-41+
                           mysql-protocol::+client-transactions+
                           mysql-protocol::+client-secure-connection+
                           mysql-protocol::+client-plugin-auth+
                           mysql-protocol::+client-ssl+)))

(defun %tls-server (&key (cert "server") context)
  "Script: greet with CLIENT_SSL, take the SSLRequest, serve TLS with CERT
(.crt / .key) on CONTEXT when given, then log in and drain. Every wait is
bounded (10 s), so a client that stalls fails the test instead of hanging it."
  (lambda (s)
    (io-socket:with-io-deadline (10)
      (%send s 0 (%tls-greeting))
      (%recv s)
      (flet ((serve ()
               (let ((tls (cl+ssl:make-ssl-server-stream
                           (%raw s) :certificate (%cert (format nil "~a.crt" cert))
                           :key (%cert (format nil "~a.key" cert)))))
                 (unwind-protect
                      (progn (%recv tls)
                        (%send tls 3 +ok+)
                        (loop while (%recv tls)))
                   (ignore-errors (close tls))))))
        (if context
            (cl+ssl:with-global-context (context) (serve))
            (serve))))))

(defun %plain-after-ssl-request (s)
  "Script: offer TLS, then answer the ClientHello in plain text."
  (%send s 0 (%tls-greeting))
  (%recv s)
  (write-sequence (%bytes "HTTP/1.0 400 Bad" 13 10 13 10) s)
  (force-output s))

(defun %tls-connect (server &rest keys)
  "Connect over TLS to SERVER (a script) with KEYS. → T when the session was
TLS, or the MYSQL-CONNECTION-ERROR."
  (with-fake-server (port) server
    (handler-case
        (let ((c (apply #'connect :host "127.0.0.1" :port port :user "app"
                                  :password "S3cr3t-pw!" :time-zone nil
                                  :connect-timeout 5 :tls :required keys)))
          (prog1 (connection-tls-p c) (disconnect c)))
      (mysql-connection-error (e) e))))

(defun %tls-cause (result)
  (and (typep result 'mysql-connection-error) (mysql-connection-error-cause result)))

(deftest tls-good-chain-and-ip-host
  (ok (eq t (%tls-connect (%tls-server) :tls-verify :required
                                        :tls-ca-file (%cert "server.crt")))
      "CA file, 127.0.0.1 in the certificate's IP entries"))

(deftest tls-ip-host-is-checked
  (let* ((e (%tls-connect (%tls-server :cert "other-host") :tls-verify :required
                          :tls-ca-file (%cert "other-host.crt")))
         (cause (%tls-cause e)))
    (ok (typep cause 'cl-stack-ssl:ssl-verify-error)
        "a trusted chain for another name: refused")
    (ok (equal "127.0.0.1" (and cause (cl-stack-ssl:tls-error-hostname cause))))
    (ng (search "S3cr3t" (princ-to-string e)) "no password in the error")))

(deftest tls-verify-ca-checks-the-chain-only
  ;; #13: :verify-ca (libmysqlclient VERIFY_CA): the chain, not the host name
  (ok (eq t (%tls-connect (%tls-server :cert "other-host") :tls-verify :verify-ca
                                                           :tls-ca-file (%cert "other-host.crt")))
      "a trusted chain for another name: accepted")
  (let ((cause (%tls-cause (%tls-connect (%tls-server :cert "other-host") :tls-verify :verify-ca))))
    (ok (typep cause 'cl-stack-ssl:ssl-verify-error) "OS trust store: self-signed refused"))
  (ok (signals (connect :host "127.0.0.1" :port 1 :tls-verify :sometimes) 'type-error)
      "an unknown mode: refused before any I/O"))

(deftest tls-untrusted-chain
  (let ((cause (%tls-cause (%tls-connect (%tls-server) :tls-verify :required))))
    (ok (typep cause 'cl-stack-ssl:ssl-verify-error) "OS trust store: self-signed refused")))

(deftest tls-verify-off-when-asked
  (ok (eq t (%tls-connect (%tls-server) :tls-verify nil)) ":tls-verify nil")
  (ok (eq t (%tls-connect (%tls-server))) ":auto on loopback: no check (#4)"))

(deftest tls-non-tls-peer
  (let ((cause (%tls-cause (%tls-connect #'%plain-after-ssl-request :tls-verify :required
                                         :tls-ca-file (%cert "server.crt")))))
    (ok (typep cause 'cl-stack-ssl:tls-handshake-error))
    (ok (typep (and cause (cl-stack-ssl:tls-error-cause cause)) 'cl-stack-ssl:cl+ssl-error)
        "cl+ssl's condition is kept")))

(deftest tls-silent-peer-is-bounded-by-connect-timeout
  ;; Offer TLS, take the SSLRequest, then never answer the ClientHello: the
  ;; handshake ends after :connect-timeout, not never.
  (let* ((start (get-internal-real-time))
         (e (with-fake-server (port)
                (lambda (s)
                  (%send s 0 (%tls-greeting))
                  (%recv s)
                  (io-socket:with-io-deadline (10)
                    (loop while (read-byte s nil))))
              (handler-case
                  (progn (disconnect (connect :host "127.0.0.1" :port port :user "app"
                                              :password "pw" :time-zone nil :tls :required
                                              :tls-verify nil :connect-timeout 1))
                    nil)
                (mysql-connection-error (e) e))))
         (seconds (/ (- (get-internal-real-time) start) internal-time-units-per-second)))
    (ok (typep e 'mysql-connection-error))
    (ok (< seconds 8) (format nil "within the connect timeout (~,1F s)" seconds))))

(defun %tls-silent-server (when)
  "Script: TLS upgrade, then silence. WHEN :AUTH: take the login packet and
never answer it. WHEN :RESULT: log in, take a COM_QUERY, send the column
count and stop there. Bounded (10 s) like %TLS-SERVER."
  (lambda (s)
    (io-socket:with-io-deadline (10)
      (%send s 0 (%tls-greeting))
      (%recv s)
      (let ((tls (cl+ssl:make-ssl-server-stream
                  (%raw s) :certificate (%cert "server.crt") :key (%cert "server.key"))))
        (unwind-protect
             (progn (%recv tls)
               (when (eq when :result)
                 (%send tls 3 +ok+)
                 (%recv tls)
                 (%send tls 1 (octets 1)))
               (loop while (%recv tls)))
          (ignore-errors (close tls)))))))

(defun %timed (thunk)
  "→ THUNK's value (or the MYSQL-CONNECTION-ERROR it signalled) and the seconds it took."
  (let* ((start (get-internal-real-time))
         (value (handler-case (funcall thunk) (mysql-connection-error (e) e))))
    (values value (/ (- (get-internal-real-time) start) internal-time-units-per-second))))

(deftest tls-silent-after-upgrade-is-bounded-by-connect-timeout
  ;; #15: the TLS handshake completes, then the server never answers the login
  (with-fake-server (port) (%tls-silent-server :auth)
    (multiple-value-bind (e seconds)
        (%timed (lambda ()
                  (disconnect (connect :host "127.0.0.1" :port port :user "app"
                                       :password "S3cr3t-pw!" :time-zone nil :tls :required
                                       :tls-verify nil :connect-timeout 1))
                  nil))
      (ok (typep e 'mysql-connection-error) "connect fails")
      (ok (< seconds 5) (format nil "within the connect timeout (~,1F s)" seconds))
      (ng (search "S3cr3t" (princ-to-string e)) "no password in the error"))))

(deftest tls-silent-mid-result-is-bounded-by-read-timeout
  ;; #15: logged in over TLS; the server stops in the middle of a result set
  (with-fake-server (port) (%tls-silent-server :result)
    (let ((c (connect :host "127.0.0.1" :port port :user "app" :password "S3cr3t-pw!"
                      :time-zone nil :tls :required :tls-verify nil
                      :connect-timeout 5 :read-timeout 1)))
      (ok (connection-tls-p c))
      (multiple-value-bind (e seconds) (%timed (lambda () (query c "SELECT 1") nil))
        (ok (typep e 'mysql-connection-error) "the query fails")
        (ok (< seconds 4) (format nil "within the read timeout (~,1F s)" seconds))
        (ok (not (connection-open-p c)) "and the connection is closed")))))

(deftest tls-large-reply-under-read-timeout
  ;; #15: a reply larger than one TLS chunk (64 KiB), and a large command, still arrive whole
  (let ((big (make-string 200000 :initial-element #\x))
        (seen nil))
    (with-fake-server (port)
        (lambda (s)
          (io-socket:with-io-deadline (10)
            (%send s 0 (%tls-greeting))
            (%recv s)
            (let ((tls (cl+ssl:make-ssl-server-stream
                        (%raw s) :certificate (%cert "server.crt") :key (%cert "server.key"))))
              (unwind-protect
                   (progn (%recv tls)
                     (%send tls 3 +ok+)
                     (setf seen (length (%recv tls)))
                     (%send-all tls (%text-result 253 big))
                     (loop while (%recv tls)))
                (ignore-errors (close tls))))))
      (let ((c (connect :host "127.0.0.1" :port port :user "app" :password "pw"
                        :time-zone nil :tls :required :tls-verify nil
                        :connect-timeout 5 :read-timeout 5)))
        (unwind-protect
             (let ((rows (result-rows (query c (format nil "SELECT '~a'" big)))))
               (ok (equal big (aref (first rows) 0)) "200 kB value read whole"))
          (disconnect c))))
    (ok (eql (+ 1 (length "SELECT ''") 200000) seen) "200 kB command written whole")))

(deftest tls-ca-file-keeps-stack-defaults
  ;; A server with only TLS 1.2 and RSA key exchange: the stack defaults
  ;; (TLS 1.2 floor, ECDHE suites) refuse it, with a CA file too.
  (let ((ctx (cl+ssl:make-context :verify-mode cl+ssl:+ssl-verify-none+
                                  :cipher-list "AES128-GCM-SHA256")))
    (cl-stack-ssl:ssl-ctx-set-max-proto-version ctx cl-stack-ssl:+tls1-2-version+)
    (unwind-protect
         (ok (typep (%tls-cause (%tls-connect (%tls-server :context ctx) :tls-verify :required
                                              :tls-ca-file (%cert "server.crt")))
                    'cl-stack-ssl:tls-handshake-error))
      (cl+ssl:ssl-ctx-free ctx))))
