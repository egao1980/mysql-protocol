(defpackage #:mysql-protocol
  (:use #:cl)
  (:nicknames #:stack-mysql)
  (:export
   ;; conditions
   #:mysql-error
   #:mysql-error-message
   #:mysql-connection-error
   #:mysql-connection-error-cause
   #:mysql-protocol-error
   #:mysql-auth-error
   #:mysql-server-error
   #:mysql-server-error-code
   #:mysql-server-error-sqlstate
   ;; connection
   #:mysql-connection
   #:connect
   #:disconnect
   #:with-connection
   #:connection-open-p
   #:connection-server-version
   #:connection-thread-id
   #:connection-tls-p
   #:connection-auth-plugin
   #:connection-mariadb-p
   #:connection-time-zone-offset
   #:connection-status
   #:in-transaction-p
   #:ping
   #:reset-connection
   #:use-database
   ;; queries
   #:query
   #:execute
   #:prepare
   #:execute-statement
   #:close-statement
   #:statement
   #:statement-id
   #:statement-param-count
   #:statement-columns
   ;; results
   #:mysql-result
   #:result-columns
   #:result-rows
   #:result-affected-rows
   #:result-last-insert-id
   #:result-warnings
   #:result-info
   #:result-column-names
   ;; columns
   #:column
   #:column-name
   #:column-table
   #:column-schema
   #:column-type
   #:column-type-name
   #:column-flags
   #:column-charset
   #:column-length
   #:column-decimals
   #:column-unsigned-p
   #:column-binary-p
   ;; values
   #:*json-decoder*
   #:escape-string
   #:mysql-protocol-error-cause))

(in-package #:mysql-protocol)
