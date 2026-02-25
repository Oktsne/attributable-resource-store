;; attributable-resource-store

;; ========================================
;; CONSTANT DEFINITIONS
;; ========================================
(define-constant SYSTEM_OPERATOR tx-sender)

;; ========================================
;; ERROR CONSTANTS
;; ========================================
(define-constant ERR_ITEM_NOT_FOUND (err u301))
(define-constant ERR_ITEM_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_STRING (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_NOT_AUTHORIZED (err u305))
(define-constant ERR_INVALID_LOCATION (err u306))
(define-constant ERR_OPERATION_FAILED (err u307))
(define-constant ERR_ACCESS_FORBIDDEN (err u308))
(define-constant ERR_INVALID_TOKEN (err u309))
(define-constant ERR_INVALID_PRINCIPAL (err u310))
(define-constant ERR_WATCH_EXISTS (err u311))
(define-constant ERR_WATCH_NOT_FOUND (err u312))

;; ========================================
;; DATA VARIABLE DECLARATIONS
;; ========================================
(define-data-var item-counter uint u0)

;; ========================================
;; MAP DEFINITIONS
;; ========================================

;; Principal watchlist for monitoring specific items
(define-map watchlist-registry
  { watcher-address: principal, item-reference: uint }
  {
    watch-established: uint,
    watch-modified: uint
  }
)

;; Access control list for item viewing rights
(define-map access-control-list
  { item-reference: uint, requester-address: principal }
  { 
    access-granted: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; Primary data store for item records
(define-map item-ledger
  { item-reference: uint }
  {
    item-title: (string-ascii 64),
    item-owner: principal,
    weight-units: uint,
    registered-at-block: uint,
    location-code: (string-ascii 32),
    description-field: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)


;; ========================================
;; PUBLIC FUNCTIONS - ITEM MANAGEMENT
;; ========================================

;; Register new item with full metadata validation
(define-public (register-new-item (title (string-ascii 64)) (weight uint) (location (string-ascii 32)) 
                                   (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-item-id (+ (var-get item-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_INVALID_STRING)
    (asserts! (< (len title) u65) ERR_INVALID_STRING)
    (asserts! (> (len description) u0) ERR_INVALID_STRING)
    (asserts! (< (len description) u129) ERR_INVALID_STRING)
    (asserts! (> weight u0) ERR_INVALID_VALUE)
    (asserts! (< weight u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (validate-tag-collection tags) ERR_INVALID_STRING)

    (map-insert item-ledger
      { item-reference: next-item-id }
      {
        item-title: title,
        item-owner: tx-sender,
        weight-units: weight,
        registered-at-block: block-height,
        location-code: location,
        description-field: description,
        category-tags: tags
      }
    )

    (map-insert access-control-list
      { item-reference: next-item-id, requester-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (var-set item-counter next-item-id)
    (ok next-item-id)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ITEM UPDATES
;; ========================================

;; Modify existing item metadata
(define-public (modify-item-details (item-reference uint) (new-title (string-ascii 64)) (new-weight uint) 
                                     (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                     (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get item-owner item-data) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (> (len new-title) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-title) u65) ERR_INVALID_STRING)
    (asserts! (> (len new-description) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-description) u129) ERR_INVALID_STRING)
    (asserts! (> new-weight u0) ERR_INVALID_VALUE)
    (asserts! (< new-weight u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len new-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERR_INVALID_LOCATION)
    (asserts! (validate-tag-collection new-tags) ERR_INVALID_STRING)

    (map-set item-ledger
      { item-reference: item-reference }
      (merge item-data { 
        item-title: new-title, 
        weight-units: new-weight, 
        location-code: new-location, 
        description-field: new-description, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - SECURITY OPERATIONS
;; ========================================

;; Authenticate operation with token verification
(define-public (authenticate-with-token (item-reference uint) (verification-token uint) (operation-type (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-list { item-reference: item-reference, requester-address: tx-sender }) ERR_ACCESS_FORBIDDEN))
      (hash-value (+ item-reference block-height (get weight-units item-data)))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (can-view-item item-reference tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (> (len operation-type) u0) ERR_INVALID_STRING)
    (asserts! (< (len operation-type) u33) ERR_INVALID_STRING)
    (asserts! (> verification-token u0) ERR_INVALID_TOKEN)
    (asserts! (is-eq (mod hash-value u1000) (mod verification-token u1000)) ERR_INVALID_TOKEN)

    (map-set access-control-list
      { item-reference: item-reference, requester-address: tx-sender }
      (merge access-data { granted-at-block: block-height })
    )

    (ok hash-value)
  )
)

;; ========================================
;; PRIVATE HELPER FUNCTIONS
;; ========================================

;; Verify category tag conforms to length constraints
(define-private (validate-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Ensure all tags in list meet requirements
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag-format tags)) (len tags))
  )
)

;; Check if item record exists in ledger
(define-private (item-exists (item-reference uint))
  (is-some (map-get? item-ledger { item-reference: item-reference }))
)

;; Verify ownership of item by specific principal
(define-private (is-item-owner (item-reference uint) (owner-check principal))
  (match (map-get? item-ledger { item-reference: item-reference })
    item-data (is-eq (get item-owner item-data) owner-check)
    false
  )
)

;; Validate principal is not zero address
(define-private (validate-principal (target principal))
  (not (is-eq target 'ST000000000000000000002AMW42H))
)

;; Check viewing access for principal on item
(define-private (can-view-item (item-reference uint) (requester principal))
  (match (map-get? access-control-list { item-reference: item-reference, requester-address: requester })
    access-data (get access-granted access-data)
    false
  )
)

;; Determine if item is in watchlist
(define-private (is-being-watched (item-reference uint) (watcher principal))
  (is-some (map-get? watchlist-registry { watcher-address: watcher, item-reference: item-reference }))
)

;; ========================================
;; READ-ONLY FUNCTIONS
;; ========================================

;; Retrieve access status for requester on specific item
(define-read-only (get-access-status (item-reference uint) (requester-address principal))
  (ok (can-view-item item-reference requester-address))
)

;; ========================================
;; PUBLIC FUNCTIONS - AUDIT LOGGING
;; ========================================

;; Create activity log entry for item interaction
(define-public (log-item-activity (item-reference uint) (activity-type (string-ascii 32)) (activity-notes (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (can-view-item item-reference tx-sender) ERR_ACCESS_FORBIDDEN)
    (asserts! (> (len activity-type) u0) ERR_INVALID_STRING)
    (asserts! (< (len activity-type) u33) ERR_INVALID_STRING)
    (asserts! (> (len activity-notes) u0) ERR_INVALID_STRING)
    (asserts! (< (len activity-notes) u97) ERR_INVALID_STRING)

    (map-set access-control-list
      { item-reference: item-reference, requester-address: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - VALIDATION
;; ========================================

;; Validate item data integrity
(define-public (validate-item-integrity (item-reference uint))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
      (owner-access (map-get? access-control-list { item-reference: item-reference, requester-address: (get item-owner item-data) }))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner item-reference tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (is-some owner-access) ERR_ACCESS_FORBIDDEN)
    (asserts! (and (> (len (get item-title item-data)) u0) (< (len (get item-title item-data)) u65)) ERR_INVALID_STRING)
    (asserts! (and (> (get weight-units item-data) u0) (< (get weight-units item-data) u1000000000)) ERR_INVALID_VALUE)
    (asserts! (and (> (len (get location-code item-data)) u0) (< (len (get location-code item-data)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get description-field item-data)) u0) (< (len (get description-field item-data)) u129)) ERR_INVALID_STRING)
    (asserts! (validate-tag-collection (get category-tags item-data)) ERR_INVALID_STRING)

    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ADMIN OPERATIONS
;; ========================================

;; System operator emergency transfer
(define-public (admin-force-transfer (item-reference uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SYSTEM_OPERATOR) ERR_NOT_AUTHORIZED)
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (validate-principal new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len reason) u0) ERR_INVALID_STRING)
    (asserts! (< (len reason) u65) ERR_INVALID_STRING)
    (asserts! (not (is-eq new-owner (get item-owner item-data))) ERR_INVALID_TOKEN)

    (map-set item-ledger
      { item-reference: item-reference }
      (merge item-data { item-owner: new-owner })
    )

    (map-set access-control-list
      { item-reference: item-reference, requester-address: new-owner }
      {
        access-granted: true,
        granted-by: SYSTEM_OPERATOR,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ACCESS CONTROL
;; ========================================

;; Grant viewing rights to another principal
(define-public (grant-view-access (item-reference uint) (requester-address principal))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner item-reference tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requester-address tx-sender)) ERR_INVALID_TOKEN)

    (map-set access-control-list
      { item-reference: item-reference, requester-address: requester-address }
      { 
        access-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke viewing rights from principal
(define-public (revoke-view-access (item-reference uint) (requester-address principal))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
      (access-data (unwrap! (map-get? access-control-list { item-reference: item-reference, requester-address: requester-address }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner item-reference tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq requester-address tx-sender)) ERR_INVALID_TOKEN)

    (map-delete access-control-list { item-reference: item-reference, requester-address: requester-address })

    (if (is-being-watched item-reference requester-address)
      (map-delete watchlist-registry { watcher-address: requester-address, item-reference: item-reference })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - OWNERSHIP TRANSFER
;; ========================================

;; Transfer ownership to new principal
(define-public (transfer-item-ownership (item-reference uint) (new-owner principal))
  (let
    (
      (item-data (unwrap! (map-get? item-ledger { item-reference: item-reference }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (item-exists item-reference) ERR_ITEM_NOT_FOUND)
    (asserts! (is-item-owner item-reference tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_INVALID_TOKEN)
    (asserts! (validate-principal new-owner) ERR_INVALID_PRINCIPAL)

    (map-set item-ledger
      { item-reference: item-reference }
      (merge item-data { item-owner: new-owner })
    )

    (map-set access-control-list
      { item-reference: item-reference, requester-address: new-owner }
      {
        access-granted: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

