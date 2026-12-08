(in-package #:mysql-protocol)

;;; Wire basics: constants, payload reader / writer, packet framing.
;;; Spec: MySQL client/server protocol (dev.mysql.com/doc/dev/mysql-server/
;;; latest/PAGE_PROTOCOL.html), MariaDB "clientserver-protocol".

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

;;; Capability flags
(defconstant +client-long-password+ 1)
(defconstant +client-found-rows+ 2)
(defconstant +client-long-flag+ 4)
(defconstant +client-connect-with-db+ 8)
(defconstant +client-protocol-41+ 512)
(defconstant +client-ssl+ 2048)
(defconstant +client-transactions+ 8192)
(defconstant +client-secure-connection+ 32768)
(defconstant +client-multi-statements+ 65536)
(defconstant +client-multi-results+ 131072)
(defconstant +client-ps-multi-results+ (ash 1 18))
(defconstant +client-plugin-auth+ (ash 1 19))
(defconstant +client-plugin-auth-lenenc-data+ (ash 1 21))

;;; Server status flags
(defconstant +status-in-trans+ 1)
(defconstant +status-autocommit+ 2)
(defconstant +status-more-results+ 8)

;;; Commands
(defconstant +com-quit+ #x01)
(defconstant +com-init-db+ #x02)
(defconstant +com-query+ #x03)
(defconstant +com-ping+ #x0e)
(defconstant +com-stmt-prepare+ #x16)
(defconstant +com-stmt-execute+ #x17)
(defconstant +com-stmt-close+ #x19)
(defconstant +com-reset-connection+ #x1f)

;;; utf8mb4_general_ci: known to every MySQL >= 5.5 and MariaDB.
(defconstant +charset-utf8mb4+ 45)
(defconstant +charset-binary+ 63)
(defconstant +max-packet+ #xffffff)

;;; ---------------------------------------------------------------------------
;;; Payload reader
;;; ---------------------------------------------------------------------------

(defstruct (reader (:constructor make-reader (buf &optional (pos 0))))
  (buf (make-array 0 :element-type '(unsigned-byte 8)) :type octets)
  (pos 0 :type fixnum))

(defun %short (what)
  (error 'mysql-protocol-error :message (format nil "packet too short reading ~a" what)))

(defun reader-remaining (r)
  (- (length (reader-buf r)) (reader-pos r)))

(defun reader-done-p (r)
  (>= (reader-pos r) (length (reader-buf r))))

(defun read-u8 (r)
  (let ((p (reader-pos r)) (b (reader-buf r)))
    (when (>= p (length b)) (%short "int<1>"))
    (setf (reader-pos r) (1+ p))
    (aref b p)))

(defun peek-u8 (r)
  (let ((p (reader-pos r)) (b (reader-buf r)))
    (and (< p (length b)) (aref b p))))

(defun read-uint (r n)
  "Little-endian unsigned integer of N octets."
  (let ((p (reader-pos r)) (b (reader-buf r)) (v 0))
    (when (> (+ p n) (length b)) (%short (format nil "int<~d>" n)))
    (dotimes (i n)
      (setf v (logior v (ash (aref b (+ p i)) (* 8 i)))))
    (setf (reader-pos r) (+ p n))
    v))

(defun read-sint (r n)
  (let ((v (read-uint r n))
        (bits (* 8 n)))
    (if (logbitp (1- bits) v) (- v (ash 1 bits)) v)))

(defun read-lenenc-int (r)
  "Length-encoded integer; NIL for the NULL marker #xFB."
  (let ((b (read-u8 r)))
    (cond ((< b #xfb) b)
          ((= b #xfb) nil)
          ((= b #xfc) (read-uint r 2))
          ((= b #xfd) (read-uint r 3))
          ((= b #xfe) (read-uint r 8))
          (t (error 'mysql-protocol-error
                    :message "bad length-encoded integer prefix #xFF")))))

(defun read-bytes (r n)
  (let ((p (reader-pos r)) (b (reader-buf r)))
    (when (> (+ p n) (length b)) (%short (format nil "string<~d>" n)))
    (setf (reader-pos r) (+ p n))
    (subseq b p (+ p n))))

(defun read-lenenc-bytes (r)
  (let ((n (read-lenenc-int r)))
    (and n (read-bytes r n))))

(defun read-rest (r)
  (read-bytes r (reader-remaining r)))

(defun read-nul-bytes (r)
  (let* ((b (reader-buf r))
         (p (reader-pos r))
         (end (or (position 0 b :start p) (length b))))
    (setf (reader-pos r) (min (length b) (1+ end)))
    (subseq b p end)))

(defun utf8 (octets)
  (encoding-protocol:decode octets :encoding :utf-8))

(defun to-utf8 (string)
  (coerce (encoding-protocol:encode string :encoding :utf-8) 'octets))

(defun read-lenenc-string (r)
  (let ((b (read-lenenc-bytes r)))
    (and b (utf8 b))))

(defun read-nul-string (r)
  (utf8 (read-nul-bytes r)))

;;; ---------------------------------------------------------------------------
;;; Payload writer
;;; ---------------------------------------------------------------------------

(defun make-writer ()
  (make-array 64 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))

(defun write-u8 (w b) (vector-push-extend b w) w)

(defun write-uint (w n v)
  (dotimes (i n w)
    (vector-push-extend (ldb (byte 8 (* 8 i)) v) w)))

(defun write-bytes (w octets)
  (loop for b across octets do (vector-push-extend b w))
  w)

(defun write-lenenc-int (w v)
  (cond ((< v 251) (write-u8 w v))
        ((< v #x10000) (write-u8 w #xfc) (write-uint w 2 v))
        ((< v #x1000000) (write-u8 w #xfd) (write-uint w 3 v))
        (t (write-u8 w #xfe) (write-uint w 8 v))))

(defun write-lenenc-bytes (w octets)
  (write-lenenc-int w (length octets))
  (write-bytes w octets))

(defun write-nul-bytes (w octets)
  (write-bytes w octets)
  (write-u8 w 0))

(defun writer-octets (w)
  (coerce w 'octets))
