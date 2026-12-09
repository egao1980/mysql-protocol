(in-package #:mysql-protocol/tests)

;;; Offline: wire codecs, scrambles, value decoding / parameter encoding.

(defun hex (octets) (format nil "~(~{~2,'0x~}~)" (coerce octets 'list)))
(defun octets (&rest bytes) (coerce bytes '(simple-array (unsigned-byte 8) (*))))
(defun scramble-1-20 ()
  (coerce (loop for i from 1 to 20 collect i) '(simple-array (unsigned-byte 8) (*))))

;; Vectors from PyMySQL's _auth.scramble_native_password / scramble_caching_sha2.
(deftest-parametrize auth-scrambles
    ((fn password expected)
     ('mysql-protocol::scramble-native-password "secret"
      "b32bb3a583e1340c0a1108d58b1be49781ad8c2f")
     ('mysql-protocol::scramble-native-password "pässwörd"
      "9891a8536587af22d12e126cf5f7a8ea86d63b0e")
     ('mysql-protocol::scramble-caching-sha2 "secret"
      "746ebe205d56a0707acb3e796e834e0dd7b1d61743b26bd5202c7a623230c7c9"))
  (ok (equal expected (hex (funcall fn password (scramble-1-20))))))

(deftest auth-empty-password
  (ok (zerop (length (mysql-protocol::scramble-native-password "" (scramble-1-20)))))
  (ok (signals (mysql-protocol::auth-response "client_ed25519" "x" (scramble-1-20))
               'mysql-auth-error)))

(deftest-parametrize lenenc-roundtrip
    ((n) 0 250 251 65535 65536 16777215 16777216 18446744073709551615)
  (let ((w (mysql-protocol::make-writer)))
    (mysql-protocol::write-lenenc-int w n)
    (ok (= n (mysql-protocol::read-lenenc-int
              (mysql-protocol::make-reader (mysql-protocol::writer-octets w)))))))

(deftest lenenc-null
  (ok (null (mysql-protocol::read-lenenc-int (mysql-protocol::make-reader (octets #xfb))))))

(deftest short-packet-signals
  (ok (signals (mysql-protocol::read-uint (mysql-protocol::make-reader (octets 1)) 4)
               'mysql-protocol-error)))

(deftest-parametrize decimal-text
    ((text expected)
     ("0" 0) ("-12.34" -617/50) ("1.50" 3/2) ("12345678901234567890.0123456789"
                                             123456789012345678900123456789/10000000000)
     ("-0.0000000001" -1/10000000000) ("1E+3" 1000) ("2.5e-1" 1/4))
  (ok (eql expected (mysql-protocol::parse-decimal text))))

(deftest decimal-bad
  (ok (signals (mysql-protocol::parse-decimal "abc") 'mysql-protocol-error)))

(defun col (type &key (charset 45) (flags 0))
  (make-instance 'column :schema "s" :table "t" :name "c" :charset charset :length 0
                         :type type :flags flags :decimals 0))

(defun text-value (type text &rest keys)
  (mysql-protocol::decode-text-value (apply #'col type keys)
                                     (and text (mysql-protocol::to-utf8 text)) 0))

(deftest text-values
  (ok (null (text-value 3 nil)))
  (ok (eql -5 (text-value 3 "-5")))
  (ok (eql 18446744073709551615 (text-value 8 "18446744073709551615" :flags 32)))
  (ok (eql 1.1f0 (text-value 4 "1.1")))
  (ok (eql 1d-300 (text-value 5 "1e-300")))
  (ok (eql 3/2 (text-value 246 "1.50")))
  (ok (equal "héllo" (text-value 253 "héllo")))
  (ok (equalp (octets 104 105) (text-value 252 "hi" :charset 63)))
  (ok (equal "0000-00-00" (text-value 10 "0000-00-00")))
  (ok (equal "2026-02-28" (stack-datetime:print-iso-date (text-value 10 "2026-02-28"))))
  (let ((m (text-value 12 "2026-12-08 10:11:12.123456")))
    (ok (typep m 'stack-datetime:moment))
    (ok (= 123456000 (stack-datetime:time-of-day-nano (stack-datetime:moment-time m)))))
  (let ((z (text-value 7 "2026-12-08 10:11:12")))
    (ok (typep z 'stack-datetime:zoned-moment))
    (ok (= 0 (stack-datetime:zoned-moment-offset-seconds z))))
  (ok (= (* -1 (+ (* 838 3600) (* 59 60) 59) 1000000000)
         (stack-datetime:duration-total-nanos (text-value 11 "-838:59:59"))))
  (ok (= 2730 (mysql-protocol::decode-text-value (col 16 :charset 63) (octets #x0a #xaa) 0))))

(deftest json-decoder-hook
  (let ((*json-decoder* (lambda (s) (list :json s))))
    (ok (equal '(:json "[1]") (text-value 245 "[1]")))))

(defun roundtrip-binary (value type &rest keys)
  "Encode VALUE as a parameter, decode it as a binary cell of TYPE."
  (multiple-value-bind (code unsigned bytes) (mysql-protocol::encode-param value 0)
    (declare (ignore code))
    (mysql-protocol::decode-binary-value
     (apply #'col type (if unsigned (list* :flags 32 keys) keys))
     (mysql-protocol::make-reader bytes) 0)))

(deftest-parametrize binary-param-roundtrip
    ((value type)
     (0 8) (-1 8) ((1- (expt 2 63)) 8) ((- (expt 2 63)) 8) ((1- (expt 2 64)) 8)
     (1.5d0 5) (1.25f0 4) ("ünï" 253))
  (ok (equal value (roundtrip-binary value type))))

(deftest binary-temporal-roundtrip
  (let* ((m (stack-datetime:make-moment (stack-datetime:make-date 2026 12 8)
                                        (stack-datetime:make-time-of-day 1 2 3 4000)))
         (back (roundtrip-binary m 12)))
    (ok (stack-datetime:value= m back)))
  (let* ((d (stack-datetime:make-date 1999 1 31)))
    (ok (stack-datetime:value= d (roundtrip-binary d 10))))
  (let ((dur (stack-datetime:make-duration -3661 0)))
    (ok (= (stack-datetime:duration-total-nanos dur)
           (stack-datetime:duration-total-nanos (roundtrip-binary dur 11))))))

(deftest zoned-param-goes-utc
  (let* ((m (stack-datetime:make-moment (stack-datetime:make-date 2026 1 1)
                                        (stack-datetime:make-time-of-day 12)))
         (z (stack-datetime:make-zoned-moment m 3600 (stack-datetime:make-fixed-offset-zone 3600)))
         (back (roundtrip-binary z 12)))
    (ok (= 11 (stack-datetime:time-of-day-hour (stack-datetime:moment-time back))))))

(deftest-parametrize decimal-param-text
    ((ratio text)
     (3/2 "1.5") (-617/50 "-12.34") (1/10000000000 "0.0000000001"))
  (ok (equal text (mysql-protocol::%decimal-text ratio))))

(deftest unbindable-param
  (ok (signals (mysql-protocol::encode-param (make-hash-table) 0) 'mysql-error)))

(deftest escape
  (ok (equal "a\\'b\\\\c\\n" (escape-string (format nil "a'b\\c~%")))))

(deftest tls-verify-defaults
  ;; #4: :auto verifies remote hosts, not loopback
  (dolist (host '("localhost" "LOCALHOST" "127.0.0.1" "127.10.0.3" "::1"))
    (ok (null (mysql-protocol::%effective-verify :auto host)) host))
  (dolist (host '("db.example.com" "10.0.0.5" "192.168.1.2" "127.example.com" "2001:db8::1"))
    (ok (eq :required (mysql-protocol::%effective-verify :auto host)) host))
  (ok (null (mysql-protocol::%effective-verify nil "db.example.com")) "explicit opt-out")
  (ok (eq :optional (mysql-protocol::%effective-verify :optional "localhost"))))
