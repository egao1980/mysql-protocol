(in-package #:mysql-protocol/tests)

;;; Offline: a loopback fake server (io-socket) scripted packet by packet.

(defun %bytes (&rest parts)
  "Octets of PARTS: octet vectors, strings (UTF-8), integers (one octet)."
  (let ((w (mysql-protocol::make-writer)))
    (dolist (p parts (mysql-protocol::writer-octets w))
      (etypecase p
        (integer (mysql-protocol::write-u8 w p))
        (string (mysql-protocol::write-bytes w (mysql-protocol::to-utf8 p)))
        (vector (mysql-protocol::write-bytes w (coerce p '(simple-array (unsigned-byte 8) (*)))))))))

(defun %lenenc (x)
  (let ((w (mysql-protocol::make-writer)))
    (mysql-protocol::write-lenenc-bytes
     w (if (stringp x)
           (mysql-protocol::to-utf8 x)
           (coerce x '(simple-array (unsigned-byte 8) (*)))))
    (mysql-protocol::writer-octets w)))

(defun %send (stream seq payload)
  (let ((n (length payload)))
    (write-sequence (octets (ldb (byte 8 0) n) (ldb (byte 8 8) n) (ldb (byte 8 16) n) seq)
                    stream)
    (write-sequence payload stream)
    (force-output stream)))

(defun %recv (stream)
  "Next packet payload from the client, or NIL at end of stream."
  (let ((header (make-array 4 :element-type '(unsigned-byte 8))))
    (when (= 4 (read-sequence header stream))
      (let ((body (make-array (logior (aref header 0) (ash (aref header 1) 8)
                                      (ash (aref header 2) 16))
                              :element-type '(unsigned-byte 8))))
        (read-sequence body stream)
        body))))

(defun %greeting (plugin &key (caps (logior mysql-protocol::+client-long-password+
                                             mysql-protocol::+client-protocol-41+
                                             mysql-protocol::+client-transactions+
                                             mysql-protocol::+client-secure-connection+
                                             mysql-protocol::+client-plugin-auth+)))
  "HandshakeV10 with no CLIENT_SSL, naming PLUGIN."
  (%bytes 10 "8.0.40-fake" 0 1 0 0 0
          #(1 2 3 4 5 6 7 8) 0
          (ldb (byte 8 0) caps) (ldb (byte 8 8) caps) 45 2 0
          (ldb (byte 8 16) caps) (ldb (byte 8 24) caps) 21
          (make-array 10 :initial-element 0)
          #(9 10 11 12 13 14 15 16 17 18 19 20) 0
          plugin 0))

(defparameter +ok+ (octets 0 0 0 2 0 0 0))
(defparameter +eof+ (octets #xfe 0 0 2 0))

(defun %column (name type)
  (%bytes (%lenenc "def") (%lenenc "s") (%lenenc "t") (%lenenc "t")
          (%lenenc name) (%lenenc name) #x0c 45 0 0 0 0 0 type 0 0 0 0 0))

(defun %text-result (type &rest rows)
  "Packets of a one-column text result set; each row is a string or octets."
  (append (list (octets 1) (%column "c" type) +eof+)
          (mapcar #'%lenenc rows)
          (list +eof+)))

(defun %send-all (stream packets &key (start 1))
  (loop for p in packets for seq from start do (%send stream seq p)))

(defun call-with-fake-server (script fn)
  "Run SCRIPT (a function of the client stream) on one loopback connection in a
thread; call FN with the port. → FN's values; the thread is joined after."
  (let* ((listener (io-socket:socket-listen "127.0.0.1" 0))
         (thread (bt2:make-thread
                  (lambda ()
                    (let ((s (ignore-errors (io-socket:socket-accept listener :timeout 10))))
                      (when s
                        (unwind-protect (ignore-errors (funcall script s))
                          (ignore-errors (close s))))))
                  :name "mysql fake server")))
    (unwind-protect (funcall fn (io-socket:socket-listener-port listener))
      (io-socket:close-listener listener)
      (bt2:join-thread thread))))

(defmacro with-fake-server ((port) script &body body)
  `(call-with-fake-server ,script (lambda (,port) ,@body)))

(defun %fake-connect (port &rest keys)
  (apply #'connect :host "127.0.0.1" :port port :user "app" :password "S3cr3t-pw!"
                   :time-zone nil :connect-timeout 5 keys))

(defun %contains-p (haystack needle)
  (search (mysql-protocol::to-utf8 needle) haystack))

(defun %login (stream)
  "Greet with mysql_native_password, take the response, answer OK."
  (%send stream 0 (%greeting "mysql_native_password"))
  (%recv stream)
  (%send stream 2 +ok+))

;;; #8: cleartext password only on TLS, and only when asked for

(deftest clear-password-greeting-on-plain-connection
  (let ((seen (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
    (with-fake-server (port)
        (lambda (s)
          (%send s 0 (%greeting "mysql_clear_password"))
          (loop for p = (%recv s) while p
                do (loop for b across p do (vector-push-extend b seen))))
      (ok (signals (%fake-connect port) 'mysql-auth-error)))
    (ok (zerop (length seen)) "nothing written")
    (ng (%contains-p seen "S3cr3t-pw!"))))

(deftest clear-password-greeting-opt-in-still-needs-tls
  (let ((seen '()))
    (with-fake-server (port)
        (lambda (s)
          (%send s 0 (%greeting "mysql_clear_password"))
          (loop for p = (%recv s) while p do (push p seen)))
      (ok (signals (%fake-connect port :allow-cleartext-password t) 'mysql-auth-error)))
    (ok (null seen))))

(deftest clear-password-auth-switch-on-plain-connection
  (let ((seen '()))
    (with-fake-server (port)
        (lambda (s)
          (%send s 0 (%greeting "mysql_native_password"))
          (push (%recv s) seen)
          (%send s 2 (%bytes #xfe "mysql_clear_password" 0))
          (loop for p = (%recv s) while p do (push p seen)))
      (ok (signals (%fake-connect port :allow-cleartext-password t) 'mysql-auth-error)))
    (ok (= 1 (length seen)) "only the handshake response")
    (ng (some (lambda (p) (%contains-p p "S3cr3t-pw!")) seen))))

;;; #9: a reply not read to its end closes the connection

(deftest bad-row-closes-connection
  (with-fake-server (port)
      (lambda (s)
        (%login s)
        (%recv s)                         ; query 1: a row with invalid UTF-8
        (%send-all s (%text-result 253 (octets #xff #xfe #xfd) "after"))
        (%recv s)                         ; query 2
        (%send-all s (%text-result 253 "alice-private-row"))
        (%recv s)
        (%send-all s (%text-result 253 "public-row")))
    (let ((c (%fake-connect port)))
      (unwind-protect
           (progn
             (let ((e (handler-case (query c "SELECT bad FROM t")
                        (error (e) e))))
               (ok (typep e 'mysql-protocol-error) "decode error is a protocol error")
               (ok (typep e 'mysql-error))
               (ok (mysql-protocol-error-cause e) "carries the cause"))
             (ng (connection-open-p c))
             (ok (signals (query c "SELECT secret FROM alice") 'mysql-connection-error)))
        (disconnect c)))))

(deftest json-decoder-error-closes-connection
  (with-fake-server (port)
      (lambda (s)
        (%login s)
        (%recv s)
        (%send-all s (%text-result 245 "[1]" "[2]"))
        (%recv s))
    (let ((c (%fake-connect port)))
      (unwind-protect
           (let ((*json-decoder* (lambda (text) (error "no JSON here: ~a" text))))
             (ok (signals (query c "SELECT j FROM t") 'mysql-protocol-error))
             (ng (connection-open-p c)))
        (disconnect c)))))

(deftest timeout-mid-reply-closes-connection
  (with-fake-server (port)
      (lambda (s)
        (%login s)
        (%recv s)
        (%send s 1 (octets 1))            ; column count, then nothing for a while
        (sleep 2)
        (%send-all s (rest (%text-result 253 "late")) :start 2)
        (%recv s))
    (let ((c (%fake-connect port)))
      (unwind-protect
           (progn
             (ok (signals (bt2:with-timeout (0.5) (query c "SELECT slow"))
                          'bt2:timeout))
             (ng (connection-open-p c)))
        (disconnect c)))))

(deftest server-error-keeps-connection
  (with-fake-server (port)
      (lambda (s)
        (%login s)
        (%recv s)
        (%send s 1 (%bytes #xff 122 4 "#42S02" "Table 't' doesn't exist"))
        (%recv s)
        (%send-all s (%text-result 253 "fine")))
    (let ((c (%fake-connect port)))
      (unwind-protect
           (progn
             (ok (signals (query c "SELECT x FROM t") 'mysql-server-error))
             (ok (connection-open-p c))
             (ok (equal '(("fine")) (rows (query c "SELECT 'fine'")))))
        (disconnect c)))))

;;; #10: zero or invalid date parts stay text, the same on both protocols

(defun %binary-date-cell (y mo d &optional time)
  (if time
      (octets 7 (ldb (byte 8 0) y) (ldb (byte 8 8) y) mo d 0 0 0)
      (octets 4 (ldb (byte 8 0) y) (ldb (byte 8 8) y) mo d)))

(deftest-parametrize odd-dates-text-and-binary
    ((text y mo d)
     ("0000-00-00" 0 0 0)
     ("2024-00-00" 2024 0 0)
     ("2024-01-00" 2024 1 0)
     ("2024-00-15" 2024 0 15)
     ("2024-02-30" 2024 2 30)
     ("2023-02-29" 2023 2 29)
     ("0000-01-01" 0 1 1))
  (ok (equal text (text-value 10 text)) "text DATE")
  (ok (equal text (mysql-protocol::decode-binary-value
                   (col 10) (mysql-protocol::make-reader (%binary-date-cell y mo d)) 0))
      "binary DATE")
  (let ((dt (concatenate 'string text " 00:00:00")))
    (ok (equal dt (text-value 12 dt)) "text DATETIME")
    (ok (equal dt (mysql-protocol::decode-binary-value
                   (col 12) (mysql-protocol::make-reader (%binary-date-cell y mo d t)) 0))
        "binary DATETIME")))

(deftest valid-dates-still-parse
  (ok (typep (text-value 10 "2024-02-29") 'stack-datetime:date))
  (ok (typep (text-value 12 "2024-12-31 23:59:59") 'stack-datetime:moment)))

(deftest invalid-date-end-to-end
  (with-fake-server (port)
      (lambda (s)
        (%login s)
        (%recv s)
        (%send-all s (%text-result 10 "2024-02-30")))
    (let ((c (%fake-connect port)))
      (unwind-protect
           (ok (equal '(("2024-02-30")) (rows (query c "SELECT d FROM t"))))
        (disconnect c)))))
