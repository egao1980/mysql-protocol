(in-package #:mysql-protocol)

;;; COM_QUERY (text protocol) and COM_STMT_* (binary protocol, prepared
;;; statements). Results are read fully before the call returns.

(defclass mysql-result ()
  ((columns :initarg :columns :initform nil :reader result-columns
            :documentation "List of COLUMN, NIL for a statement without a result set.")
   (rows :initarg :rows :initform nil :reader result-rows
         :documentation "List of simple-vectors, one value per column.")
   (affected-rows :initarg :affected-rows :initform nil :reader result-affected-rows)
   (last-insert-id :initarg :last-insert-id :initform nil :reader result-last-insert-id)
   (warnings :initarg :warnings :initform 0 :reader result-warnings)
   (info :initarg :info :initform "" :reader result-info))
  (:documentation "One result: a result set (COLUMNS + ROWS) or an OK summary."))

(defmethod print-object ((r mysql-result) stream)
  (print-unreadable-object (r stream :type t)
    (if (result-columns r)
        (format stream "~d column~:p, ~d row~:p"
                (length (result-columns r)) (length (result-rows r)))
        (format stream "~@[affected ~d~]~@[ insert-id ~d~]"
                (result-affected-rows r) (result-last-insert-id r)))))

(defun result-column-names (result)
  (mapcar #'column-name (result-columns result)))

(defun %ok-result (connection payload)
  (multiple-value-bind (affected id warnings info) (parse-ok-packet connection payload)
    (make-instance 'mysql-result :affected-rows affected :last-insert-id id
                                 :warnings warnings :info info)))

(defun %read-columns (connection n)
  (let ((cols (loop repeat n collect (parse-column-definition (%read-packet connection)))))
    (let ((eof (%read-packet connection)))
      (unless (eof-packet-p eof)
        (error 'mysql-protocol-error :message "expected EOF after column definitions"))
      (parse-eof-packet connection eof))
    cols))

(defmacro %decoding ((column) &body body)
  "Run BODY; an error from decoding COLUMN's value (invalid UTF-8, a bad number,
a *JSON-DECODER* failure) becomes MYSQL-PROTOCOL-ERROR with the cause (#9)."
  `(handler-bind ((error (lambda (e)
                           (unless (typep e 'mysql-error)
                             (error 'mysql-protocol-error
                                    :message (format nil "cannot decode column ~a"
                                                     (column-name ,column))
                                    :cause e)))))
     ,@body))

(defun %parse-text-row (payload columns tz)
  (let ((r (make-reader payload))
        (row (make-array (length columns))))
    (loop for col in columns
          for i from 0
          do (setf (svref row i) (%decoding (col) (decode-text-value col (read-lenenc-bytes r) tz))))
    row))

(defun %parse-binary-row (payload columns tz)
  (let* ((n (length columns))
         (r (make-reader payload 1))
         (bitmap (read-bytes r (floor (+ n 7 2) 8)))
         (row (make-array n)))
    (loop for col in columns
          for i from 0
          for bit = (+ i 2)
          do (setf (svref row i)
                   (if (logbitp (mod bit 8) (aref bitmap (floor bit 8)))
                       nil
                       (%decoding (col) (decode-binary-value col r tz)))))
    row))

(defun %read-one-result (connection binary)
  "→ (values result more-results-p)."
  (let ((p (%read-packet connection)))
    (cond
      ((ok-packet-p p)
       (values (%ok-result connection p)
               (logtest +status-more-results+ (connection-status connection))))
      ((err-packet-p p) (signal-err-packet p))
      ((= (aref p 0) #xfb)
       ;; LOCAL INFILE request: answer with an empty file, then refuse.
       (%write-packet connection (make-array 0 :element-type '(unsigned-byte 8)))
       (let ((reply (%read-packet connection)))
         (when (err-packet-p reply) (signal-err-packet reply)))
       (error 'mysql-protocol-error :message "LOAD DATA LOCAL INFILE is not supported"))
      (t
       (let* ((n (read-lenenc-int (make-reader p)))
              (columns (%read-columns connection n))
              (tz (connection-time-zone-offset connection))
              (rows '())
              (warnings 0)
              (error-payload nil))
         (loop
           (let ((row (%read-packet connection)))
             (cond ((eof-packet-p row)
                    (setf warnings (parse-eof-packet connection row))
                    (return))
                   ((err-packet-p row) (setf error-payload row) (return))
                   (t (push (if binary
                                (%parse-binary-row row columns tz)
                                (%parse-text-row row columns tz))
                            rows)))))
         (when error-payload (signal-err-packet error-payload))
         (values (make-instance 'mysql-result :columns columns :rows (nreverse rows)
                                              :warnings warnings)
                 (logtest +status-more-results+ (connection-status connection))))))))

(defun %read-results (connection binary)
  "Read every result of the command. → (values first-result other-results)."
  (let ((results '()))
    (loop
      (multiple-value-bind (result more) (%read-one-result connection binary)
        (push result results)
        (unless more (return))))
    (setf results (nreverse results))
    (values (first results) (rest results))))

(defun query (connection sql)
  "Run SQL text (COM_QUERY, text protocol). → (values result more-results);
MORE-RESULTS lists the results after the first (CALL, multi statements)."
  (check-type sql string)
  (%with-command (connection "query")
    (%start-command connection +com-query+ (to-utf8 sql))
    (%read-results connection nil)))

;;; ---------------------------------------------------------------------------
;;; Prepared statements
;;; ---------------------------------------------------------------------------

(defclass statement ()
  ((connection :initarg :connection :reader statement-connection)
   (id :initarg :id :reader statement-id)
   (param-count :initarg :param-count :reader statement-param-count)
   (columns :initarg :columns :reader statement-columns)
   (sql :initarg :sql :reader statement-sql))
  (:documentation "A server-side prepared statement (COM_STMT_PREPARE)."))

(defun prepare (connection sql)
  "COM_STMT_PREPARE. Placeholders are ?. → STATEMENT."
  (check-type sql string)
  (%with-command (connection "prepare")
    (%start-command connection +com-stmt-prepare+ (to-utf8 sql))
    (let ((p (%read-packet connection)))
      (when (err-packet-p p) (signal-err-packet p))
      (let* ((r (make-reader p 1))
             (id (read-uint r 4))
             (ncols (read-uint r 2))
             (nparams (read-uint r 2)))
        (when (plusp nparams) (%read-columns connection nparams))
        (make-instance 'statement
                       :connection connection :id id :param-count nparams
                       :columns (when (plusp ncols) (%read-columns connection ncols))
                       :sql sql)))))

(defun close-statement (statement)
  "COM_STMT_CLOSE (no reply)."
  (let ((connection (statement-connection statement)))
    (when (connection-open-p connection)
      (%with-command (connection "stmt-close")
        (let ((w (make-writer)))
          (write-uint w 4 (statement-id statement))
          (%start-command connection +com-stmt-close+ (writer-octets w))))))
  (values))

(defun execute-statement (statement &optional params)
  "COM_STMT_EXECUTE with PARAMS (a list). → (values result more-results)."
  (let* ((connection (statement-connection statement))
         (n (statement-param-count statement))
         (params (coerce params 'list)))
    (unless (= n (length params))
      (error 'mysql-error
             :message (format nil "statement takes ~d parameter~:p, got ~d"
                              n (length params))))
    (let ((w (make-writer))
          (tz (connection-time-zone-offset connection)))
      (write-uint w 4 (statement-id statement))
      (write-u8 w 0)                      ; CURSOR_TYPE_NO_CURSOR
      (write-uint w 4 1)                  ; iteration count
      (when (plusp n)
        (let ((bitmap (make-array (floor (+ n 7) 8) :element-type '(unsigned-byte 8)
                                                    :initial-element 0))
              (types (make-writer))
              (vals (make-writer)))
          (loop for v in params
                for i from 0
                do (multiple-value-bind (type unsigned octets) (encode-param v tz)
                     (when (null octets)
                       (setf (aref bitmap (floor i 8))
                             (logior (aref bitmap (floor i 8)) (ash 1 (mod i 8)))))
                     (write-u8 types type)
                     (write-u8 types (if unsigned #x80 0))
                     (when octets (write-bytes vals octets))))
          (write-bytes w bitmap)
          (write-u8 w 1)                  ; new-params-bound
          (write-bytes w types)
          (write-bytes w vals)))
      (%with-command (connection "execute")
        (%start-command connection +com-stmt-execute+ (writer-octets w))
        (%read-results connection t)))))

(defun execute (connection sql &optional params)
  "Run SQL with PARAMS. No PARAMS: QUERY (text protocol). With PARAMS: prepare,
execute (binary protocol), close. → (values result more-results)."
  (if (null params)
      (query connection sql)
      (let ((stmt (prepare connection sql)))
        (unwind-protect (execute-statement stmt params)
          (close-statement stmt)))))
