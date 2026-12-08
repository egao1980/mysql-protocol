(in-package #:mysql-protocol/tests)

;;; PyMySQL parity: parity/pymysql-<flavor>.sexp (parity/gen_pymysql.py)
;;; holds PyMySQL's values for the same SQL. Each case runs twice here: text
;;; protocol (QUERY) and binary protocol (PREPARE + EXECUTE-STATEMENT).

(defparameter *parity-dir*
  (asdf:system-relative-pathname "mysql-protocol" "parity/"))

(defun load-fixture (flavor)
  (with-open-file (in (merge-pathnames (format nil "pymysql-~(~a~).sexp" flavor) *parity-dir*)
                      :external-format :utf-8)
    (let ((*read-eval* nil)) (read in))))

(defun %iso-moment (m)
  (let* ((d (stack-datetime:moment-date m))
         (tm (stack-datetime:moment-time m))
         (us (floor (stack-datetime:time-of-day-nano tm) 1000)))
    (format nil "~aT~2,'0d:~2,'0d:~2,'0d~[~:;.~:*~6,'0d~]"
            (stack-datetime:print-iso-date d)
            (stack-datetime:time-of-day-hour tm) (stack-datetime:time-of-day-minute tm)
            (stack-datetime:time-of-day-second tm) us)))

(defun %hex (v) (format nil "~(~{~2,'0x~}~)" (coerce v 'list)))

(defun value-matches-p (kind text v)
  "Does Lisp value V match PyMySQL's (KIND TEXT)?"
  (ecase kind
    (none (null v))
    (int (and (integerp v) (= v (parse-integer text))))
    (decimal (and (rationalp v)
                  (let ((slash (position #\/ text)))
                    (= v (/ (parse-integer text :end slash)
                            (parse-integer text :start (1+ slash)))))))
    (float (and (floatp v)
                (let ((py (let ((*read-default-float-format* 'double-float))
                            (coerce (read-from-string (substitute #\d #\e text)) 'double-float))))
                  (= v (coerce py (type-of v))))))
    (str (equal v text))
    ;; BIT comes back as an integer here, bytes in PyMySQL.
    (bytes (or (and (vectorp v) (not (stringp v)) (equal text (%hex v)))
               (and (integerp v) (= v (if (zerop (length text)) 0 (parse-integer text :radix 16))))))
    (datetime (let ((m (if (typep v 'stack-datetime:zoned-moment)
                           (stack-datetime:zoned-moment-moment v)
                           v)))
                (and (typep m 'stack-datetime:moment) (equal text (%iso-moment m)))))
    (date (and (typep v 'stack-datetime:date)
               (equal text (stack-datetime:print-iso-date v))))
    (timedelta (and (typep v 'stack-datetime:duration)
                    (= (* 1000 (parse-integer text))
                       (stack-datetime:duration-total-nanos v))))))

(defun %run-case (c sql via)
  (if (eq via :text)
      (query c sql)
      (let ((st (prepare c sql)))
        (unwind-protect (execute-statement st)
          (close-statement st)))))

(defun parity-score (c fixture)
  "→ (values agree total mismatches). One unit per value."
  (let ((agree 0) (total 0) (bad '()))
    (dolist (sql (getf fixture :setup)) (query c sql))
    (dolist (case (getf fixture :cases))
      (dolist (via '(:text :binary))
        (let* ((result (%run-case c (getf case :sql) via))
               (got (rows result)))
          (incf total)
          (if (equal (getf case :columns) (result-column-names result))
              (incf agree)
              (push (list (getf case :name) via :columns) bad))
          (incf total)
          (if (= (length got) (length (getf case :rows)))
              (incf agree)
              (push (list (getf case :name) via :row-count) bad))
          (loop for want-row in (getf case :rows)
                for got-row in got
                do (loop for (kind text) in want-row
                         for v in got-row
                         for name in (getf case :columns)
                         do (incf total)
                            (if (value-matches-p kind text v)
                                (incf agree)
                                (push (list (getf case :name) via name kind text v) bad)))))))
    (dolist (dml (getf fixture :dml))
      (let ((r (query c (getf dml :sql))))
        (incf total 2)
        (if (eql (getf dml :affected) (result-affected-rows r))
            (incf agree)
            (push (list (getf dml :name) :affected (result-affected-rows r)) bad))
        (if (eql (getf dml :insert-id) (result-last-insert-id r))
            (incf agree)
            (push (list (getf dml :name) :insert-id (result-last-insert-id r)) bad))))
    (query c "DROP TABLE IF EXISTS parity_types")
    (values agree total (nreverse bad))))

(deftest parity-pymysql
  (with-live (c)
    (let ((flavor (if (connection-mariadb-p c) :mariadb :mysql)))
      (multiple-value-bind (agree total bad) (parity-score c (load-fixture flavor))
        (format t "~&;; PyMySQL parity (~(~a~)): ~d of ~d agree~%" flavor agree total)
        (dolist (b bad) (format t ";;   mismatch ~s~%" b))
        (ok (= agree total))))))
