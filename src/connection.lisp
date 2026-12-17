(in-package #:mysql-protocol)

;;; Connection: TCP through io-socket (deadline-bounded, every OS), optional
;;; TLS upgrade through cl-stack-ssl (cl+ssl), HandshakeV10 +
;;; HandshakeResponse41, auth plugins mysql_native_password and
;;; caching_sha2_password (fast path; full auth over TLS).

(defclass mysql-connection ()
  ((host :initarg :host :reader connection-host)
   (port :initarg :port :reader connection-port)
   (user :initarg :user :reader connection-user)
   (password :initarg :password)
   (database :initarg :database :accessor connection-database)
   (tls :initarg :tls)
   (tls-verify :initarg :tls-verify)
   (tls-ca-file :initarg :tls-ca-file :initform nil)
   (server-public-key :initarg :server-public-key :initform nil)
   (get-server-public-key :initarg :get-server-public-key :initform nil)
   (allow-cleartext-password :initarg :allow-cleartext-password :initform nil)
   (connect-timeout :initarg :connect-timeout)
   (read-timeout :initarg :read-timeout)
   (time-zone :initarg :time-zone)
   (socket :initform nil :accessor %socket)
   (stream :initform nil :accessor %stream)
   (seq :initform 0 :accessor %seq)
   (capabilities :initform 0 :accessor %capabilities)
   (server-version :initform nil :reader connection-server-version
                   :writer (setf %server-version))
   (thread-id :initform nil :reader connection-thread-id
              :writer (setf %thread-id))
   (tls-p :initform nil :reader connection-tls-p :writer (setf %tls-p))
   (auth-plugin :initform nil :reader connection-auth-plugin
                :writer (setf %auth-plugin))
   (status :initform 0 :reader connection-status :writer (setf %status))
   (tz-offset :initform nil :reader connection-time-zone-offset
              :writer (setf %tz-offset)
              :documentation "Session time_zone offset in seconds when it is a
fixed offset this client set (CONNECT :time-zone); else NIL.")
   (lock :initform (bt2:make-recursive-lock :name "mysql-connection") :reader %lock))
  (:documentation "One MySQL / MariaDB session. Commands are serialized by a lock;
one result is read fully before the next command (buffered, like PyMySQL's
default cursor)."))

(defmethod print-object ((c mysql-connection) stream)
  (print-unreadable-object (c stream :type t :identity t)
    (format stream "~a@~a:~d~@[ ~a~]~:[ closed~;~]"
            (connection-user c) (connection-host c) (connection-port c)
            (connection-server-version c) (connection-open-p c))))

(defun connection-open-p (connection)
  (and (%stream connection) t))

(defun connection-mariadb-p (connection)
  (let ((v (connection-server-version connection)))
    (and v (search "MariaDB" v) t)))

(defun in-transaction-p (connection)
  "True while the server reports an open transaction (SERVER_STATUS_IN_TRANS)."
  (logtest +status-in-trans+ (connection-status connection)))

;;; ---------------------------------------------------------------------------
;;; Transport
;;; ---------------------------------------------------------------------------

(defun %drop (connection)
  "Close the transport without a COM_QUIT. Idempotent."
  (let ((stream (%stream connection))
        (socket (%socket connection)))
    (setf (%stream connection) nil
          (%socket connection) nil)
    (unwind-protect
         (handler-case
             (when (and stream (not (eq stream socket)))
               (close stream :abort t))
           ((or stream-error usocket:socket-error cl-stack-ssl:cl+ssl-error) () nil))
      (handler-case
          (when socket (close socket :abort t))
        ((or stream-error usocket:socket-error) () nil)))))

(defmacro %with-transport ((connection what) &body body)
  "Run BODY; a transport failure closes CONNECTION and signals
MYSQL-CONNECTION-ERROR (CAUSE = the original condition)."
  (let ((c (gensym "C")) (e (gensym "E")))
    `(let ((,c ,connection))
       (handler-case (progn ,@body)
         ((or io-socket:io-timeout io-socket:io-socket-error
              usocket:socket-error usocket:ns-error stream-error end-of-file
              ;; handshake failures (TLS-ERROR) and cl+ssl's own on reads and writes
              cl-stack-ssl:tls-error cl-stack-ssl:cl+ssl-error
              #+sbcl sb-bsd-sockets:socket-error
              #+sbcl sb-bsd-sockets:name-service-error
              #+sbcl sb-sys:deadline-timeout)
             (,e)
           (%drop ,c)
           (error 'mysql-connection-error
                  :message (format nil "~a ~a:~d" ,what (connection-host ,c)
                                   (connection-port ,c))
                  :cause ,e))))))

(defun %stream-or-error (connection)
  (or (%stream connection)
      (error 'mysql-connection-error :message "connection is closed")))

(defconstant +tls-chunk+ 65536
  "Octets read or written over TLS under one idle window.")

(defun %tls-window (connection direction)
  "Over TLS, the socket's idle window for DIRECTION (:READ or :WRITE), in
seconds, else NIL. cl+ssl reads and writes the raw descriptor, which the
deadline-stream's windows do not bound, so each TLS transfer runs under
WITH-IO-DEADLINE of that window instead (#15)."
  (let ((socket (%socket connection)))
    (when (and socket (connection-tls-p connection))
      (if (eq direction :read)
          (io-socket:deadline-stream-read-timeout socket)
          (io-socket:deadline-stream-write-timeout socket)))))

(defun %transfer (connection direction fn start end)
  "Call FN on [START, END): at once on a plain socket (its own windows
apply), in +TLS-CHUNK+ pieces each under the idle window over TLS. FN takes a
chunk's START and END and returns the octets it moved; fewer ends the
transfer. → the position reached."
  (let ((window (%tls-window connection direction)))
    (if (null window)
        (+ start (funcall fn start end))
        (loop while (< start end)
              do (let* ((stop (min end (+ start +tls-chunk+)))
                        (moved (io-socket:with-io-deadline (window)
                                 (funcall fn start stop))))
                   (incf start moved)
                   (when (< start stop)
                     (return start)))
              finally (return start)))))

(defun %read-exactly (connection stream buf)
  (let ((n (%transfer connection :read
                      (lambda (start end)
                        (- (read-sequence buf stream :start start :end end) start))
                      0 (length buf))))
    (when (< n (length buf))
      (error 'end-of-file :stream stream))
    buf))

(defun %read-packet (connection)
  "Next payload (octets), joining 16 MiB continuation packets."
  (let ((stream (%stream-or-error connection))
        (header (make-array 4 :element-type '(unsigned-byte 8)))
        (parts '()))
    (loop
      (%read-exactly connection stream header)
      (let* ((len (logior (aref header 0) (ash (aref header 1) 8) (ash (aref header 2) 16)))
             (body (make-array len :element-type '(unsigned-byte 8))))
        (setf (%seq connection) (logand #xff (1+ (aref header 3))))
        (%read-exactly connection stream body)
        (push body parts)
        (when (< len +max-packet+)
          (return))))
    (if (null (rest parts))
        (first parts)
        (let ((w (make-writer)))
          (dolist (p (nreverse parts) (writer-octets w))
            (write-bytes w p))))))

(defun %write-packet (connection payload)
  "Frame PAYLOAD (split at 16 MiB) with the next sequence ids and flush.
Over TLS each piece runs under the write window (#15)."
  (let ((stream (%stream-or-error connection))
        (header (make-array 4 :element-type '(unsigned-byte 8)))
        (start 0)
        (n (length payload)))
    (flet ((put (octets start end)
             (%transfer connection :write
                        (lambda (s e) (write-sequence octets stream :start s :end e) (- e s))
                        start end)))
      (loop
        (let ((len (min +max-packet+ (- n start))))
          (setf (aref header 0) (ldb (byte 8 0) len)
                (aref header 1) (ldb (byte 8 8) len)
                (aref header 2) (ldb (byte 8 16) len)
                (aref header 3) (%seq connection))
          (setf (%seq connection) (logand #xff (1+ (%seq connection))))
          (put header 0 4)
          (put payload start (+ start len))
          (incf start len)
          (when (< len +max-packet+)
            (return))))
      (let ((window (%tls-window connection :write)))
        (if window
            (io-socket:with-io-deadline (window) (force-output stream))
            (force-output stream))))))

;;; ---------------------------------------------------------------------------
;;; Generic packets
;;; ---------------------------------------------------------------------------

(defun err-packet-p (payload) (and (plusp (length payload)) (= #xff (aref payload 0))))
(defun ok-packet-p (payload) (and (plusp (length payload)) (= #x00 (aref payload 0))))
(defun eof-packet-p (payload)
  (and (plusp (length payload)) (= #xfe (aref payload 0)) (< (length payload) 9)))

(defun signal-err-packet (payload)
  (let ((r (make-reader payload 1)))
    (let ((code (read-uint r 2))
          (state nil))
      (when (eql (peek-u8 r) (char-code #\#))
        (read-u8 r)
        (setf state (utf8 (read-bytes r 5))))
      (error 'mysql-server-error :code code :sqlstate state
                                 :message (utf8 (read-rest r))))))

(defun parse-ok-packet (connection payload)
  "→ (values affected-rows last-insert-id warnings info). Updates status."
  (let* ((r (make-reader payload 1))
         (affected (read-lenenc-int r))
         (insert-id (read-lenenc-int r))
         (status (read-uint r 2))
         (warnings (read-uint r 2))
         (info (if (reader-done-p r) "" (utf8 (read-rest r)))))
    (setf (%status connection) status)
    (values affected insert-id warnings info)))

(defun parse-eof-packet (connection payload)
  "→ warnings. Updates status."
  (let ((r (make-reader payload 1)))
    (if (>= (reader-remaining r) 4)
        (let ((warnings (read-uint r 2)))
          (setf (%status connection) (read-uint r 2))
          warnings)
        0)))

(defun %start-command (connection command &optional payload)
  "Send COMMAND byte + PAYLOAD as a new exchange (sequence 0)."
  (setf (%seq connection) 0)
  (let ((w (make-writer)))
    (write-u8 w command)
    (when payload (write-bytes w payload))
    (%write-packet connection (writer-octets w))))

(defun %expect-ok (connection)
  (let ((p (%read-packet connection)))
    (cond ((ok-packet-p p) (parse-ok-packet connection p))
          ((err-packet-p p) (signal-err-packet p))
          (t (error 'mysql-protocol-error :message "expected an OK packet")))))

;;; ---------------------------------------------------------------------------
;;; Handshake
;;; ---------------------------------------------------------------------------

(defun %ip-literal-p (host)
  (or (find #\: host)
      (every (lambda (c) (or (digit-char-p c) (char= c #\.))) host)))

(defun %loopback-p (host)
  "HOST names this machine: localhost, 127.0.0.0/8 or ::1."
  (or (string-equal host "localhost")
      (string= host "::1")
      (and (> (length host) 4) (string= "127." host :end2 4)
           (%ip-literal-p host))))

(defun %effective-verify (tls-verify host)
  "cl-stack-ssl :verify for TLS-VERIFY: :AUTO verifies (:REQUIRED) unless HOST is
loopback (#4); :VERIFY-CA checks the chain only (:CHAIN, #13)."
  (case tls-verify
    (:auto (if (%loopback-p host) nil :required))
    (:verify-ca :chain)
    (t tls-verify)))

(defun %start-tls (connection)
  "Wrap the socket in TLS (cl-stack-ssl): the stack's TLS defaults, and the
host name (an IP literal: the certificate's IP entries) checked unless
TLS-VERIFY says NIL. The handshake runs under WITH-IO-DEADLINE of
CONNECT-TIMEOUT seconds: cl+ssl waits on the raw descriptor, which the
socket's own idle windows do not bound."
  (with-slots (host tls-verify tls-ca-file connect-timeout) connection
    (let* ((socket (%socket connection))
           (raw (or (io-socket:deadline-stream-fd socket)
                    (usocket:socket-stream (io-socket:deadline-stream-socket socket)))))
      (flet ((handshake ()
               (cl-stack-ssl:make-tls-client-stream raw :hostname host
                                                        :verify (%effective-verify tls-verify host)
                                                        :ca-file tls-ca-file)))
        (setf (%stream connection)
              (if connect-timeout
                  (io-socket:with-io-deadline (connect-timeout) (handshake))
                  (handshake))
              (%tls-p connection) t)))))

(defun %client-capabilities (server-caps database tls)
  (logand server-caps
          (logior +client-long-password+ +client-long-flag+ +client-protocol-41+
                  +client-transactions+ +client-secure-connection+
                  +client-multi-results+ +client-ps-multi-results+
                  +client-plugin-auth+ +client-plugin-auth-lenenc-data+
                  (if database +client-connect-with-db+ 0)
                  (if tls +client-ssl+ 0))))

(defun %write-handshake-prefix (w caps)
  (write-uint w 4 caps)
  (write-uint w 4 +max-packet+)
  (write-u8 w +charset-utf8mb4+)
  (write-bytes w (make-array 23 :element-type '(unsigned-byte 8) :initial-element 0)))

(defun %check-auth-plugin (connection plugin)
  "Refuse mysql_clear_password before the password is written: it needs TLS
and the :ALLOW-CLEARTEXT-PASSWORD opt-in, whether the greeting or an
AuthSwitchRequest names it (#8)."
  (when (string= plugin "mysql_clear_password")
    (unless (connection-tls-p connection)
      (error 'mysql-auth-error
             :message "server asked for mysql_clear_password on a plain connection"))
    (unless (slot-value connection 'allow-cleartext-password)
      (error 'mysql-auth-error
             :message "server asked for mysql_clear_password: connect with
:allow-cleartext-password t to send the password over TLS"))))

(defun %handshake (connection)
  (with-slots (user password database tls) connection
    (let* ((p (%read-packet connection))
           (r (make-reader p)))
      (when (err-packet-p p) (signal-err-packet p))
      (let ((proto (read-u8 r)))
        (unless (= proto 10)
          (error 'mysql-protocol-error
                 :message (format nil "unsupported handshake protocol ~d" proto))))
      (setf (%server-version connection) (read-nul-string r))
      (setf (%thread-id connection) (read-uint r 4))
      (let* ((scramble1 (read-bytes r 8))
             (_ (read-u8 r))
             (cap-low (read-uint r 2))
             (_charset (read-u8 r))
             (status (read-uint r 2))
             (cap-high (read-uint r 2))
             (auth-len (read-u8 r))
             (_reserved (read-bytes r 10))
             (caps (logior cap-low (ash cap-high 16)))
             (scramble2 (read-bytes r (min (reader-remaining r)
                                           (max 13 (- auth-len 8)))))
             (plugin (if (reader-done-p r) "mysql_native_password" (read-nul-string r)))
             (scramble (concatenate 'octets scramble1
                                    (subseq scramble2 0 (min 12 (length scramble2)))))
             (server-tls (logtest caps +client-ssl+))
             (use-tls (ecase tls
                        ((nil) nil)
                        (:preferred server-tls)
                        ((t :required)
                         (unless server-tls
                           (error 'mysql-connection-error
                                  :message "TLS required but the server does not offer it"))
                         t)))
             (client-caps (%client-capabilities caps database use-tls)))
        (declare (ignore _ _charset _reserved))
        (setf (%status connection) status
              (%capabilities connection) client-caps)
        (when use-tls
          (let ((w (make-writer)))
            (%write-handshake-prefix w client-caps)
            (%write-packet connection (writer-octets w)))
          (%start-tls connection))
        (let ((w (make-writer))
              (auth (progn (%check-auth-plugin connection plugin)
                      (auth-response plugin password scramble))))
          (%write-handshake-prefix w client-caps)
          (write-nul-bytes w (to-utf8 (or user "")))
          (if (logtest client-caps +client-plugin-auth-lenenc-data+)
              (write-lenenc-bytes w auth)
              (progn (write-u8 w (length auth)) (write-bytes w auth)))
          (when database (write-nul-bytes w (to-utf8 database)))
          (when (logtest client-caps +client-plugin-auth+)
            (write-nul-bytes w (to-utf8 plugin)))
          (%write-packet connection (writer-octets w)))
        (%auth-loop connection plugin scramble)))))

(defun %auth-loop (connection plugin scramble)
  (with-slots (password) connection
    (loop
      (let ((p (%read-packet connection)))
        (case (and (plusp (length p)) (aref p 0))
          (#x00 (parse-ok-packet connection p)
           (setf (%auth-plugin connection) plugin)
           (return connection))
          (#xff (signal-err-packet p))
          (#xfe                           ; AuthSwitchRequest
           (let ((r (make-reader p 1)))
             (setf plugin (read-nul-string r))
             (let ((data (read-rest r)))
               (setf scramble (if (and (plusp (length data))
                                       (zerop (aref data (1- (length data)))))
                                  (subseq data 0 (1- (length data)))
                                  data))))
           (%check-auth-plugin connection plugin)
           (%write-packet connection (auth-response plugin password scramble)))
          (#x01                           ; AuthMoreData
           (unless (string= plugin "caching_sha2_password")
             (error 'mysql-protocol-error
                    :message (format nil "unexpected auth data for ~a" plugin)))
           (let ((code (and (> (length p) 1) (aref p 1))))
             (case code
               (3 nil)                    ; fast auth ok: OK packet follows
               (4 (%full-auth connection password scramble)) ; full auth
               (t (error 'mysql-protocol-error
                         :message (format nil "bad caching_sha2 auth state ~a" code))))))
          (t (error 'mysql-protocol-error :message "unexpected packet during auth")))))))

(defun %server-public-key (connection)
  "PEM of the server's RSA key: the one given to CONNECT, else asked for
(caching_sha2 request 2) when :GET-SERVER-PUBLIC-KEY allows it."
  (with-slots (server-public-key get-server-public-key) connection
    (cond (server-public-key server-public-key)
          (get-server-public-key
           (%write-packet connection (make-array 1 :element-type '(unsigned-byte 8)
                                                   :initial-element 2))
           (let ((p (%read-packet connection)))
             (unless (and (> (length p) 1) (= (aref p 0) #x01))
               (when (and (plusp (length p)) (= (aref p 0) #xff))
                 (signal-err-packet p))
               (error 'mysql-protocol-error :message "bad public key packet"))
             (subseq p 1)))
          (t (error 'mysql-auth-error
                    :message "caching_sha2_password full authentication on a plain connection
needs the server's RSA key: connect with :tls, :server-public-key (PEM), or
:get-server-public-key t (the key then comes unauthenticated over the wire)")))))

(defun %full-auth (connection password scramble)
  "caching_sha2_password full auth: cleartext over TLS, else the password
(NUL-terminated) XOR the scramble, RSA-OAEP(SHA-1) to the server's key."
  (let ((w (make-writer)))
    (write-nul-bytes w (to-utf8 (or password "")))
    (let ((pw (writer-octets w)))
      (%write-packet
       connection
       (if (connection-tls-p connection)
           pw
           (stack-crypto:rsa-encrypt
            (%xor pw scramble)
            (stack-crypto:load-public-key (%server-public-key connection) :backend nil)
            :hash :sha1 :backend nil))))))

(defun %parse-offset (zone)
  "Seconds east of UTC for \"+HH:MM\" / \"-HH:MM\" / \"UTC\", else NIL."
  (cond ((null zone) nil)
        ((member zone '("UTC" "+00:00" "-00:00" "Z") :test #'string-equal) 0)
        ((and (= (length zone) 6) (find (char zone 0) "+-") (char= (char zone 3) #\:)
              (digit-char-p (char zone 1)) (digit-char-p (char zone 2))
              (digit-char-p (char zone 4)) (digit-char-p (char zone 5)))
         (* (if (char= (char zone 0) #\-) -1 1)
            (+ (* 3600 (parse-integer zone :start 1 :end 3))
               (* 60 (parse-integer zone :start 4 :end 6)))))
        (t nil)))

(defun %setup-session (connection)
  (with-slots (time-zone) connection
    (when time-zone
      (query connection (format nil "SET time_zone = '~a'" (escape-string time-zone)))
      (setf (%tz-offset connection) (%parse-offset time-zone)))))

(defun %open (connection)
  (with-slots (host port connect-timeout read-timeout) connection
    (let ((done nil))
      (unwind-protect
           (progn
             (%with-transport (connection "connect")
               (let ((socket (io-socket:socket-connect host port
                                                       :connect-timeout connect-timeout
                                                       :read-timeout (or read-timeout
                                                                         connect-timeout)
                                                       :write-timeout connect-timeout)))
                 (setf (%socket connection) socket
                       (%stream connection) socket)
                 (%handshake connection)
                 (setf (io-socket:deadline-stream-read-timeout socket) read-timeout)))
             (%setup-session connection)
             (setf done t)
             connection)
        (unless done (%drop connection))))))

(defun connect (&key (host "127.0.0.1") (port 3306) user password database
                  (tls :preferred) (tls-verify :auto) tls-ca-file (connect-timeout 10)
                  (read-timeout nil) (time-zone "+00:00")
                  server-public-key get-server-public-key allow-cleartext-password)
  "Open a MySQL / MariaDB session. → MYSQL-CONNECTION.
 - TLS: NIL (never), :PREFERRED (default: when the server offers it, like the
   mysql CLI), T or :REQUIRED. TLS-VERIFY: :AUTO (default) checks the
   certificate chain and host name (an IP address: the certificate's IP
   entries) against the OS trust store unless HOST is loopback (localhost,
   127.x, ::1); :REQUIRED always does; :VERIFY-CA (libmysqlclient VERIFY_CA)
   checks the chain only, not the host name; :OPTIONAL checks a certificate
   only when sent; NIL checks nothing. TLS-CA-FILE (PEM) replaces the trust
   store, for self-signed or private-CA servers; the stack's TLS defaults (TLS
   1.2 floor, ECDHE + AEAD) apply either way. :VERIFY-CA trusts every
   certificate the CA issued: use it with the server's own CA (MySQL's
   auto-generated ca.pem, whose server certificate names no host), not with
   the OS trust store. :PREFERRED still falls back to plain TCP when the server
   offers no TLS: use :TLS :REQUIRED against strippers. A failed TLS handshake
   is a MYSQL-CONNECTION-ERROR whose CAUSE is a CL-STACK-SSL:TLS-ERROR.
 - CONNECT-TIMEOUT bounds connect + handshake; READ-TIMEOUT is the idle window
   of each later read (NIL: none — long queries are fine). Over TLS too: each
   TLS read and write waits at most that window (#15).
 - TIME-ZONE sets the session time_zone (default \"+00:00\", so TIMESTAMP values
   are UTC zoned-moments); NIL keeps the server's.
 - caching_sha2_password full auth without TLS encrypts the password to the
   server's RSA key: SERVER-PUBLIC-KEY (PEM string or octets), or with
   GET-SERVER-PUBLIC-KEY T the server sends it (unauthenticated: a
   man-in-the-middle can swap it). Neither: MYSQL-AUTH-ERROR.
 - ALLOW-CLEARTEXT-PASSWORD T lets a server that asks for mysql_clear_password
   (PAM, LDAP) have the password, over TLS only. Default NIL: MYSQL-AUTH-ERROR
   before the password is sent, like libmysqlclient's ENABLE_CLEARTEXT_PLUGIN.
A failed connect offers RETRY."
  (check-type tls-verify (member :auto :required :verify-ca :optional nil))
  (loop
    (restart-case
        (return
         (%open (make-instance 'mysql-connection
                               :host host :port port :user user :password password
                               :database database :tls tls :tls-verify tls-verify
                               :tls-ca-file tls-ca-file
                               :connect-timeout connect-timeout
                               :read-timeout read-timeout :time-zone time-zone
                               :server-public-key server-public-key
                               :get-server-public-key get-server-public-key
                               :allow-cleartext-password allow-cleartext-password)))
      (retry ()
        :report "Try to connect again."
        nil))))

(defun disconnect (connection)
  "Send COM_QUIT (best effort) and close. Idempotent."
  (bt2:with-recursive-lock-held ((%lock connection))
    (when (%stream connection)
      (handler-case (%with-transport (connection "quit")
                      (%start-command connection +com-quit+))
        (mysql-connection-error () nil))
      (%drop connection)))
  (values))

(defmacro with-connection ((var &rest connect-args) &body body)
  `(let ((,var (connect ,@connect-args)))
     (unwind-protect (progn ,@body)
       (disconnect ,var))))

(defmacro %with-command ((connection what) &body body)
  "Run one command exchange under the connection lock. An exit that leaves the
reply unread (any error but an ERR packet that ends it, a timeout, a throw)
closes the connection, so no later command reads this one's packets (#9)."
  (let ((c (gensym "C")) (done (gensym "DONE")))
    `(let ((,c ,connection) (,done nil))
       (bt2:with-recursive-lock-held ((%lock ,c))
         (unwind-protect
              (handler-bind ((mysql-server-error
                               (lambda (e) (declare (ignore e)) (setf ,done t))))
                (multiple-value-prog1 (%with-transport (,c ,what) ,@body)
                  (setf ,done t)))
           (unless ,done (%drop ,c)))))))

(defun ping (connection)
  "COM_PING. → T, or signals."
  (%with-command (connection "ping")
    (%start-command connection +com-ping+)
    (%expect-ok connection)
    t))

(defun reset-connection (connection)
  "COM_RESET_CONNECTION: roll back, drop temporaries and prepared statements,
reset session variables; then re-apply the session time zone."
  (%with-command (connection "reset")
    (%start-command connection +com-reset-connection+)
    (%expect-ok connection))
  (%setup-session connection)
  t)

(defun use-database (connection database)
  "COM_INIT_DB."
  (%with-command (connection "init-db")
    (%start-command connection +com-init-db+ (to-utf8 database))
    (%expect-ok connection))
  (setf (connection-database connection) database)
  t)
