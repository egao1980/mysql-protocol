(in-package #:mysql-protocol)

;;; Column definitions and value codecs (text and binary protocol).
;;;
;;; Lisp values:
;;;   integers (signed / unsigned, any width) → INTEGER
;;;   DECIMAL → exact RATIONAL (1.50 → 3/2)
;;;   FLOAT → SINGLE-FLOAT, DOUBLE → DOUBLE-FLOAT
;;;   DATE → stack-datetime:date, DATETIME → moment, TIME → duration
;;;   TIMESTAMP → zoned-moment in the session offset when it is known
;;;              (CONNECT :time-zone, default +00:00), else moment
;;;   zero dates (0000-00-00 …) → the text as the server sends it
;;;   BIT → non-negative INTEGER
;;;   CHAR / VARCHAR / TEXT / ENUM / SET → STRING
;;;   JSON → STRING, or (funcall *JSON-DECODER* string) when set
;;;   BINARY / VARBINARY / BLOB / GEOMETRY → (unsigned-byte 8) vector
;;;   NULL → NIL

(defvar *json-decoder* nil
  "NIL (JSON columns come back as strings) or a function of one string.")

;;; Type codes
(defconstant +type-decimal+ 0)
(defconstant +type-tiny+ 1)
(defconstant +type-short+ 2)
(defconstant +type-long+ 3)
(defconstant +type-float+ 4)
(defconstant +type-double+ 5)
(defconstant +type-null+ 6)
(defconstant +type-timestamp+ 7)
(defconstant +type-longlong+ 8)
(defconstant +type-int24+ 9)
(defconstant +type-date+ 10)
(defconstant +type-time+ 11)
(defconstant +type-datetime+ 12)
(defconstant +type-year+ 13)
(defconstant +type-newdate+ 14)
(defconstant +type-varchar+ 15)
(defconstant +type-bit+ 16)
(defconstant +type-json+ 245)
(defconstant +type-newdecimal+ 246)
(defconstant +type-enum+ 247)
(defconstant +type-set+ 248)
(defconstant +type-tiny-blob+ 249)
(defconstant +type-medium-blob+ 250)
(defconstant +type-long-blob+ 251)
(defconstant +type-blob+ 252)
(defconstant +type-var-string+ 253)
(defconstant +type-string+ 254)
(defconstant +type-geometry+ 255)

(defconstant +flag-unsigned+ 32)

(defparameter +type-names+
  '((0 . :decimal) (1 . :tiny) (2 . :short) (3 . :long) (4 . :float)
    (5 . :double) (6 . :null) (7 . :timestamp) (8 . :longlong) (9 . :int24)
    (10 . :date) (11 . :time) (12 . :datetime) (13 . :year) (14 . :newdate)
    (15 . :varchar) (16 . :bit) (245 . :json) (246 . :newdecimal) (247 . :enum)
    (248 . :set) (249 . :tiny-blob) (250 . :medium-blob) (251 . :long-blob)
    (252 . :blob) (253 . :var-string) (254 . :string) (255 . :geometry)))

(defclass column ()
  ((schema :initarg :schema :reader column-schema)
   (table :initarg :table :reader column-table)
   (name :initarg :name :reader column-name)
   (charset :initarg :charset :reader column-charset)
   (length :initarg :length :reader column-length)
   (type :initarg :type :reader column-type
         :documentation "Wire type code (integer).")
   (flags :initarg :flags :reader column-flags)
   (decimals :initarg :decimals :reader column-decimals))
  (:documentation "A result set column definition (Protocol::ColumnDefinition41)."))

(defmethod print-object ((c column) stream)
  (print-unreadable-object (c stream :type t)
    (format stream "~a ~(~a~)" (column-name c) (column-type-name c))))

(defun column-type-name (column)
  "Keyword for COLUMN's wire type (:longlong, :newdecimal, :blob, …)."
  (or (cdr (assoc (column-type column) +type-names+)) :unknown))

(defun column-unsigned-p (column)
  (logtest +flag-unsigned+ (column-flags column)))

(defun column-binary-p (column)
  "True for octet data: charset 63 (binary) on a string / blob type."
  (and (= (column-charset column) +charset-binary+)
       (member (column-type column)
               (list +type-varchar+ +type-var-string+ +type-string+
                     +type-tiny-blob+ +type-medium-blob+ +type-long-blob+
                     +type-blob+ +type-geometry+))
       t))

(defun parse-column-definition (payload)
  (let ((r (make-reader payload)))
    (read-lenenc-bytes r)                 ; catalog "def"
    (let* ((schema (read-lenenc-string r))
           (table (read-lenenc-string r))
           (org-table (read-lenenc-string r))
           (name (read-lenenc-string r)))
      (declare (ignore org-table))
      (read-lenenc-string r)              ; org_name
      (read-lenenc-int r)                 ; length of fixed fields (#x0c)
      (make-instance 'column
                     :schema schema :table table :name name
                     :charset (read-uint r 2)
                     :length (read-uint r 4)
                     :type (read-u8 r)
                     :flags (read-uint r 2)
                     :decimals (read-u8 r)))))

;;; ---------------------------------------------------------------------------
;;; Text parsing helpers
;;; ---------------------------------------------------------------------------

(defun %bad-value (text what)
  (error 'mysql-protocol-error
         :message (format nil "cannot read ~s as ~a" text what)))

(defun parse-decimal (text)
  "Exact rational for a DECIMAL text such as -12.340 or 1E+3."
  (let* ((s (string-trim " " text))
         (n (length s))
         (i 0)
         (sign 1)
         (mant 0)
         (scale 0)
         (digits 0)
         (exp 0))
    (when (and (< i n) (find (char s i) "+-"))
      (when (char= (char s i) #\-) (setf sign -1))
      (incf i))
    (loop while (and (< i n) (digit-char-p (char s i)))
          do (setf mant (+ (* mant 10) (digit-char-p (char s i))))
             (incf digits) (incf i))
    (when (and (< i n) (char= (char s i) #\.))
      (incf i)
      (loop while (and (< i n) (digit-char-p (char s i)))
            do (setf mant (+ (* mant 10) (digit-char-p (char s i))))
               (incf digits) (incf scale) (incf i)))
    (when (and (< i n) (char-equal (char s i) #\e))
      (incf i)
      (setf exp (handler-case (parse-integer s :start i)
                  (parse-error () (%bad-value text "decimal"))))
      (setf i n))
    (unless (and (= i n) (plusp digits))
      (%bad-value text "decimal"))
    (* sign mant (expt 10 (- exp scale)))))

(defun parse-float-text (text type)
  "TYPE is SINGLE-FLOAT or DOUBLE-FLOAT."
  (unless (and (plusp (length text))
               (every (lambda (c) (or (digit-char-p c) (find c "+-.eE"))) text))
    (%bad-value text "float"))
  (let ((v (let ((*read-default-float-format* 'double-float)
                 (*read-eval* nil))
             (handler-case (read-from-string text)
               (error () (%bad-value text "float"))))))
    (unless (realp v) (%bad-value text "float"))
    (coerce v type)))

(defun %digits (s start end)
  (parse-integer s :start start :end end))

(defun %fraction-nanos (s start)
  "Nanoseconds from the digits after a decimal point at START (or 0)."
  (if (and (< start (length s)) (char= (char s start) #\.))
      (let* ((digits (subseq s (1+ start)))
             (k (length digits)))
        (if (zerop k) 0 (* (parse-integer digits) (expt 10 (- 9 k)))))
      0))

(defun %calendar-date-p (y mo d)
  "Y-MO-D is a real Gregorian date: no zero part, the day within the month.
MySQL also returns zero dates, zero months or days (no NO_ZERO_IN_DATE) and
days past the month's end (ALLOW_INVALID_DATES); those stay text (#10)."
  (and (plusp y) (<= 1 mo 12)
       (<= 1 d (stack-datetime:days-in-gregorian-month y mo))))

(defun parse-date-text (s)
  "YYYY-MM-DD → date, or the text itself for a zero or invalid date (as the
binary protocol does)."
  (let ((y (%digits s 0 4)) (mo (%digits s 5 7)) (d (%digits s 8 10)))
    (if (%calendar-date-p y mo d)
        (stack-datetime:make-date y mo d)
        s)))

(defun parse-datetime-text (s)
  "→ moment, or the text itself for a zero or invalid date."
  (if (< (length s) 19)
      (parse-date-text s)
      (let ((y (%digits s 0 4)) (mo (%digits s 5 7)) (d (%digits s 8 10)))
        (if (%calendar-date-p y mo d)
            (stack-datetime:make-moment
             (stack-datetime:make-date y mo d)
             (stack-datetime:make-time-of-day (%digits s 11 13) (%digits s 14 16)
                                              (%digits s 17 19) (%fraction-nanos s 19)))
            s))))

(defun parse-time-text (s)
  "[-]HHH:MM:SS[.ffffff] → duration."
  (let* ((neg (and (plusp (length s)) (char= (char s 0) #\-)))
         (start (if neg 1 0))
         (c1 (position #\: s :start start))
         (c2 (and c1 (position #\: s :start (1+ c1)))))
    (unless c2 (%bad-value s "time"))
    (let* ((dot (or (position #\. s :start c2) (length s)))
           (secs (+ (* 3600 (%digits s start c1))
                    (* 60 (%digits s (1+ c1) c2))
                    (%digits s (1+ c2) dot)))
           (nanos (%fraction-nanos s dot))
           (total (+ (* secs 1000000000) nanos)))
      (when neg (setf total (- total)))
      (multiple-value-bind (sec ns) (floor total 1000000000)
        (stack-datetime:make-duration sec ns)))))

(defun %zoned (moment offset)
  "MOMENT tagged with session OFFSET (seconds) when known."
  (if (and offset (typep moment 'stack-datetime:moment))
      (stack-datetime:make-zoned-moment moment offset
                                        (stack-datetime:make-fixed-offset-zone offset))
      moment))

(defun %bits-value (octets)
  (let ((v 0))
    (loop for b across octets do (setf v (logior (ash v 8) b)))
    v))

(defun %json-value (text)
  (if *json-decoder* (funcall *json-decoder* text) text))

;;; ---------------------------------------------------------------------------
;;; Text protocol values
;;; ---------------------------------------------------------------------------

(defun decode-text-value (column octets tz-offset)
  "Lisp value of OCTETS (a text-protocol cell; NIL = NULL) for COLUMN."
  (when (null octets)
    (return-from decode-text-value nil))
  (let ((type (column-type column)))
    (cond
      ((member type (list +type-tiny+ +type-short+ +type-long+ +type-longlong+
                          +type-int24+ +type-year+))
       (parse-integer (utf8 octets)))
      ((or (= type +type-decimal+) (= type +type-newdecimal+))
       (parse-decimal (utf8 octets)))
      ((= type +type-float+) (parse-float-text (utf8 octets) 'single-float))
      ((= type +type-double+) (parse-float-text (utf8 octets) 'double-float))
      ((or (= type +type-date+) (= type +type-newdate+))
       (parse-date-text (utf8 octets)))
      ((= type +type-datetime+) (parse-datetime-text (utf8 octets)))
      ((= type +type-timestamp+) (%zoned (parse-datetime-text (utf8 octets)) tz-offset))
      ((= type +type-time+) (parse-time-text (utf8 octets)))
      ((= type +type-bit+) (%bits-value octets))
      ((= type +type-json+) (%json-value (utf8 octets)))
      ((column-binary-p column) octets)
      (t (utf8 octets)))))

;;; ---------------------------------------------------------------------------
;;; Binary protocol values
;;; ---------------------------------------------------------------------------

(defun %float-from (r size)
  (first (stack-binary:unpack (if (= size 4) "<f" "<d") (read-bytes r size))))

(defun %read-binary-date (r with-time)
  "DATE / DATETIME / TIMESTAMP binary: length then fields. → date, moment or,
for a zero or invalid date, its text."
  (let ((n (read-u8 r)))
    (if (zerop n)
        (if with-time "0000-00-00 00:00:00" "0000-00-00")
        (let* ((y (read-uint r 2)) (mo (read-u8 r)) (d (read-u8 r))
               (h (if (>= n 7) (read-u8 r) 0))
               (mi (if (>= n 7) (read-u8 r) 0))
               (s (if (>= n 7) (read-u8 r) 0))
               (us (if (>= n 11) (read-uint r 4) 0)))
          (cond ((not (%calendar-date-p y mo d))
                 (if with-time
                     (format nil "~4,'0d-~2,'0d-~2,'0d ~2,'0d:~2,'0d:~2,'0d" y mo d h mi s)
                     (format nil "~4,'0d-~2,'0d-~2,'0d" y mo d)))
                (with-time
                 (stack-datetime:make-moment
                  (stack-datetime:make-date y mo d)
                  (stack-datetime:make-time-of-day h mi s (* us 1000))))
                (t (stack-datetime:make-date y mo d)))))))

(defun %read-binary-time (r)
  (let ((n (read-u8 r)))
    (if (zerop n)
        (stack-datetime:make-duration 0)
        (let* ((neg (= 1 (read-u8 r)))
               (days (read-uint r 4))
               (h (read-u8 r)) (mi (read-u8 r)) (s (read-u8 r))
               (us (if (>= n 12) (read-uint r 4) 0))
               (total (+ (* (+ (* days 86400) (* h 3600) (* mi 60) s) 1000000000)
                         (* us 1000))))
          (when neg (setf total (- total)))
          (multiple-value-bind (sec ns) (floor total 1000000000)
            (stack-datetime:make-duration sec ns))))))

(defun decode-binary-value (column r tz-offset)
  "Read one non-NULL binary-protocol value for COLUMN from reader R."
  (let ((type (column-type column))
        (unsigned (column-unsigned-p column)))
    (flet ((int (n) (if unsigned (read-uint r n) (read-sint r n))))
      (cond
        ((= type +type-tiny+) (int 1))
        ((or (= type +type-short+) (= type +type-year+)) (int 2))
        ((or (= type +type-long+) (= type +type-int24+)) (int 4))
        ((= type +type-longlong+) (int 8))
        ((= type +type-float+) (%float-from r 4))
        ((= type +type-double+) (%float-from r 8))
        ((or (= type +type-date+) (= type +type-newdate+)) (%read-binary-date r nil))
        ((= type +type-datetime+) (%read-binary-date r t))
        ((= type +type-timestamp+) (%zoned (%read-binary-date r t) tz-offset))
        ((= type +type-time+) (%read-binary-time r))
        (t (decode-text-value column (read-lenenc-bytes r) tz-offset))))))

;;; ---------------------------------------------------------------------------
;;; Parameter encoding (COM_STMT_EXECUTE)
;;; ---------------------------------------------------------------------------

(defun %moment-for-session (value tz-offset)
  "VALUE (instant / zoned-moment) as a wall-clock moment at the session offset
(UTC when unknown)."
  (let ((instant (if (typep value 'stack-datetime:zoned-moment)
                     (stack-datetime:zoned-moment-to-instant value)
                     value)))
    (stack-datetime:zoned-moment-moment
     (stack-datetime:instant-in-zone
      instant (stack-datetime:make-fixed-offset-zone (or tz-offset 0))))))

(defun %write-moment (w moment)
  (let* ((d (stack-datetime:moment-date moment))
         (tm (stack-datetime:moment-time moment))
         (us (floor (stack-datetime:time-of-day-nano tm) 1000)))
    (write-u8 w (if (zerop us) 7 11))
    (write-uint w 2 (stack-datetime:date-year d))
    (write-u8 w (stack-datetime:date-month d))
    (write-u8 w (stack-datetime:date-day d))
    (write-u8 w (stack-datetime:time-of-day-hour tm))
    (write-u8 w (stack-datetime:time-of-day-minute tm))
    (write-u8 w (stack-datetime:time-of-day-second tm))
    (unless (zerop us) (write-uint w 4 us))))

(defun %decimal-text (ratio)
  "Exact decimal text of a rational with a terminating expansion, else a
double approximation."
  (let ((den (denominator ratio)) (k 0))
    (loop while (zerop (mod den 2)) do (setf den (/ den 2)) (incf k))
    (let ((k5 0))
      (loop while (zerop (mod den 5)) do (setf den (/ den 5)) (incf k5))
      (if (/= den 1)
          (format nil "~f" (coerce ratio 'double-float))
          (let* ((scale (max k k5))
                 (scaled (* (abs ratio) (expt 10 scale)))
                 (digits (format nil "~d" scaled))
                 (digits (if (<= (length digits) scale)
                             (concatenate 'string
                                          (make-string (- (1+ scale) (length digits))
                                                       :initial-element #\0)
                                          digits)
                             digits))
                 (cut (- (length digits) scale)))
            (format nil "~:[~;-~]~a.~a" (minusp ratio)
                    (subseq digits 0 cut) (subseq digits cut)))))))

(defun encode-param (value tz-offset)
  "→ (values type-code unsigned-p value-octets-or-NIL). NIL value → NULL."
  (let ((w (make-writer)))
    (flet ((done (type &optional unsigned) (values type unsigned (writer-octets w))))
      (typecase value
        (null (values +type-null+ nil nil))
        ((eql t) (write-u8 w 1) (done +type-tiny+))
        (integer
         (cond ((<= (- (expt 2 63)) value (1- (expt 2 63)))
                (write-uint w 8 (ldb (byte 64 0) value)) (done +type-longlong+))
               ((<= 0 value (1- (expt 2 64)))
                (write-uint w 8 value) (done +type-longlong+ t))
               (t (write-lenenc-bytes w (to-utf8 (format nil "~d" value)))
                  (done +type-newdecimal+))))
        (ratio (write-lenenc-bytes w (to-utf8 (%decimal-text value)))
               (done +type-newdecimal+))
        (single-float (write-bytes w (stack-binary:pack "<f" value)) (done +type-float+))
        (real (write-bytes w (stack-binary:pack "<d" (coerce value 'double-float)))
              (done +type-double+))
        (string (write-lenenc-bytes w (to-utf8 value)) (done +type-var-string+))
        ((vector (unsigned-byte 8))
         (write-lenenc-bytes w (coerce value 'octets)) (done +type-blob+))
        (stack-datetime:date
         (write-u8 w 4)
         (write-uint w 2 (stack-datetime:date-year value))
         (write-u8 w (stack-datetime:date-month value))
         (write-u8 w (stack-datetime:date-day value))
         (done +type-date+))
        (stack-datetime:moment (%write-moment w value) (done +type-datetime+))
        ((or stack-datetime:zoned-moment stack-datetime:instant)
         (%write-moment w (%moment-for-session value tz-offset))
         (done +type-datetime+))
        (stack-datetime:duration
         (let* ((total (stack-datetime:duration-total-nanos value))
                (neg (minusp total))
                (abs (abs total)))
           (multiple-value-bind (secs ns) (floor abs 1000000000)
             (multiple-value-bind (days rem) (floor secs 86400)
               (let ((us (floor ns 1000)))
                 (write-u8 w (if (zerop us) 8 12))
                 (write-u8 w (if neg 1 0))
                 (write-uint w 4 days)
                 (write-u8 w (floor rem 3600))
                 (write-u8 w (floor (mod rem 3600) 60))
                 (write-u8 w (mod rem 60))
                 (unless (zerop us) (write-uint w 4 us))))))
         (done +type-time+))
        (t (error 'mysql-error
                  :message (format nil "cannot bind ~s as a MySQL parameter" value)))))))

;;; ---------------------------------------------------------------------------
;;; Escaping (for callers building SQL text; parameters avoid it)
;;; ---------------------------------------------------------------------------

(defun escape-string (string)
  "STRING with \\0 \\n \\r \\ ' \" and ^Z backslash-escaped (no quotes added).
Correct for sessions without NO_BACKSLASH_ESCAPES."
  (with-output-to-string (out)
    (loop for c across string
          do (case c
               (#\Nul (write-string "\\0" out))
               (#\Newline (write-string "\\n" out))
               (#\Return (write-string "\\r" out))
               (#\\ (write-string "\\\\" out))
               (#\' (write-string "\\'" out))
               (#\" (write-string "\\\"" out))
               (t (if (char= c (code-char 26))
                      (write-string "\\Z" out)
                      (write-char c out)))))))
