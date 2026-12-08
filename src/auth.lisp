(in-package #:mysql-protocol)

;;; Auth plugin scrambles. SHA-1 / SHA-256 come from crypto-protocol's
;;; built-in pure-Lisp digests (or the loaded crypto backend).

(defun %digest (algorithm &rest parts)
  (stack-crypto:digest
   (let ((all (make-writer)))
     (dolist (p parts (writer-octets all))
       (write-bytes all p)))
   :algorithm algorithm))

(defun %xor (a b)
  (let ((out (make-array (length a) :element-type '(unsigned-byte 8))))
    (dotimes (i (length a) out)
      (setf (aref out i) (logxor (aref a i) (aref b (mod i (length b))))))))

(defun scramble-native-password (password scramble)
  "mysql_native_password: SHA1(pw) XOR SHA1(scramble + SHA1(SHA1(pw)))."
  (if (zerop (length password))
      (make-array 0 :element-type '(unsigned-byte 8))
      (let* ((s1 (%digest :sha1 (to-utf8 password)))
             (s2 (%digest :sha1 s1)))
        (%xor s1 (%digest :sha1 (subseq scramble 0 20) s2)))))

(defun scramble-caching-sha2 (password scramble)
  "caching_sha2_password fast auth:
SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + scramble)."
  (if (zerop (length password))
      (make-array 0 :element-type '(unsigned-byte 8))
      (let* ((s1 (%digest :sha256 (to-utf8 password)))
             (s2 (%digest :sha256 s1)))
        (%xor s1 (%digest :sha256 s2 (subseq scramble 0 20))))))

(defun auth-response (plugin password scramble)
  "Initial auth data for PLUGIN (a string)."
  (let ((password (or password "")))
    (cond ((string= plugin "mysql_native_password")
           (scramble-native-password password scramble))
          ((string= plugin "caching_sha2_password")
           (scramble-caching-sha2 password scramble))
          ((string= plugin "mysql_clear_password")
           (let ((w (make-writer)))
             (write-nul-bytes w (to-utf8 password))
             (writer-octets w)))
          (t (error 'mysql-auth-error
                    :message (format nil "auth plugin ~s is not supported" plugin))))))
