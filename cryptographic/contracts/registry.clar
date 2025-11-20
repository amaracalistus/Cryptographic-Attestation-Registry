;; Cryptographic Attestation Registry Contract
;; A robust smart contract for cryptographic attestation and provenance management

;; Constants
(define-constant REGISTRY_ADMINISTRATOR tx-sender)
(define-constant ERR_ACCESS_DENIED (err u100))
(define-constant ERR_ATTESTATION_DUPLICATE (err u101))
(define-constant ERR_ATTESTATION_ABSENT (err u102))
(define-constant ERR_HASH_MALFORMED (err u103))
(define-constant ERR_ALREADY_CERTIFIED (err u104))
(define-constant ERR_ATTESTATION_LAPSED (err u105))
(define-constant ERR_INVALID_EXPIRATION (err u106))
(define-constant ERR_MALFORMED_INPUT (err u107))

;; Data structures
(define-map attestations
  { attestation-hash: (buff 32) }
  {
    originator: principal,
    block-height: uint,
    certified: bool,
    certifier: (optional principal),
    expiration: (optional uint),
    descriptor: (string-utf8 256),
    certification-tally: uint
  }
)

(define-map originator-attestations
  { originator: principal, attestation-index: uint }
  { attestation-hash: (buff 32) }
)

(define-map originator-attestation-tally
  { originator: principal }
  { tally: uint }
)

(define-map sanctioned-certifiers
  { certifier: principal }
  { sanctioned: bool, sanctioned-by: principal, block-height: uint }
)

;; Contract state
(define-data-var aggregate-attestations uint u0)
(define-data-var registry-suspended bool false)

;; Helper functions
(define-private (is-hash-valid (hash (buff 32)))
  (> (len hash) u0)
)

(define-private (is-registry-administrator (actor principal))
  (is-eq actor REGISTRY_ADMINISTRATOR)
)

(define-private (is-sanctioned-certifier (actor principal))
  (default-to false (get sanctioned (map-get? sanctioned-certifiers { certifier: actor })))
)

(define-private (is-attestation-lapsed (attestation-hash (buff 32)))
  (match (map-get? attestations { attestation-hash: attestation-hash })
    attestation (match (get expiration attestation)
               expiration-height (>= block-height expiration-height)
               false)
    false
  )
)

(define-private (increment-originator-attestation-tally (originator principal))
  (let ((existing-tally (default-to u0 (get tally (map-get? originator-attestation-tally { originator: originator })))))
    (map-set originator-attestation-tally { originator: originator } { tally: (+ existing-tally u1) })
    existing-tally
  )
)

(define-private (validate-descriptor (descriptor (string-utf8 256)))
  (and (> (len descriptor) u0) (<= (len descriptor) u256))
)

(define-private (validate-actor (actor principal))
  (not (is-eq actor 'SP000000000000000000002Q6VF78))
)

;; Public functions

;; Store a new attestation hash
(define-public (store-attestation (attestation-hash (buff 32)) (descriptor (string-utf8 256)) (expiration (optional uint)))
  (begin
    (asserts! (not (var-get registry-suspended)) ERR_ACCESS_DENIED)
    (asserts! (is-hash-valid attestation-hash) ERR_HASH_MALFORMED)
    (asserts! (validate-descriptor descriptor) ERR_MALFORMED_INPUT)
    (asserts! (is-none (map-get? attestations { attestation-hash: attestation-hash })) ERR_ATTESTATION_DUPLICATE)
    (asserts! (match expiration exp-height (> exp-height block-height) true) ERR_INVALID_EXPIRATION)
    
    (let ((attestation-index (increment-originator-attestation-tally tx-sender))
          (validated-descriptor descriptor))
      (map-set attestations 
        { attestation-hash: attestation-hash }
        {
          originator: tx-sender,
          block-height: block-height,
          certified: false,
          certifier: none,
          expiration: expiration,
          descriptor: validated-descriptor,
          certification-tally: u0
        }
      )
      (map-set originator-attestations 
        { originator: tx-sender, attestation-index: attestation-index }
        { attestation-hash: attestation-hash }
      )
      (var-set aggregate-attestations (+ (var-get aggregate-attestations) u1))
      (ok attestation-hash)
    )
  )
)

;; Verify an attestation (only sanctioned certifiers)
(define-public (certify-attestation (attestation-hash (buff 32)))
  (let ((attestation (unwrap! (map-get? attestations { attestation-hash: attestation-hash }) ERR_ATTESTATION_ABSENT)))
    (asserts! (not (var-get registry-suspended)) ERR_ACCESS_DENIED)
    (asserts! (or (is-registry-administrator tx-sender) (is-sanctioned-certifier tx-sender)) ERR_ACCESS_DENIED)
    (asserts! (not (get certified attestation)) ERR_ALREADY_CERTIFIED)
    (asserts! (not (is-attestation-lapsed attestation-hash)) ERR_ATTESTATION_LAPSED)
    
    (map-set attestations 
      { attestation-hash: attestation-hash }
      (merge attestation {
        certified: true,
        certifier: (some tx-sender),
        certification-tally: (+ (get certification-tally attestation) u1)
      })
    )
    (ok true)
  )
)

;; Check if attestation exists and is valid
(define-public (inspect-attestation (attestation-hash (buff 32)))
  (let ((attestation (unwrap! (map-get? attestations { attestation-hash: attestation-hash }) ERR_ATTESTATION_ABSENT)))
    (asserts! (not (is-attestation-lapsed attestation-hash)) ERR_ATTESTATION_LAPSED)
    (ok {
      exists: true,
      certified: (get certified attestation),
      originator: (get originator attestation),
      block-height: (get block-height attestation),
      certifier: (get certifier attestation),
      descriptor: (get descriptor attestation),
      certification-tally: (get certification-tally attestation)
    })
  )
)

;; Add sanctioned certifier (administrator only)
(define-public (sanction-certifier (certifier principal))
  (begin
    (asserts! (is-registry-administrator tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (var-get registry-suspended)) ERR_ACCESS_DENIED)
    (asserts! (validate-actor certifier) ERR_MALFORMED_INPUT)
    
    (let ((validated-certifier certifier))
      (map-set sanctioned-certifiers 
        { certifier: validated-certifier }
        { sanctioned: true, sanctioned-by: tx-sender, block-height: block-height }
      )
      (ok true)
    )
  )
)

;; Remove sanctioned certifier (administrator only)
(define-public (revoke-certifier (certifier principal))
  (begin
    (asserts! (is-registry-administrator tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (var-get registry-suspended)) ERR_ACCESS_DENIED)
    (asserts! (validate-actor certifier) ERR_MALFORMED_INPUT)
    
    (let ((validated-certifier certifier))
      (map-delete sanctioned-certifiers { certifier: validated-certifier })
      (ok true)
    )
  )
)

;; Update attestation descriptor (originator only)
(define-public (update-descriptor (attestation-hash (buff 32)) (revised-descriptor (string-utf8 256)))
  (let ((attestation (unwrap! (map-get? attestations { attestation-hash: attestation-hash }) ERR_ATTESTATION_ABSENT)))
    (asserts! (is-eq tx-sender (get originator attestation)) ERR_ACCESS_DENIED)
    (asserts! (not (var-get registry-suspended)) ERR_ACCESS_DENIED)
    (asserts! (validate-descriptor revised-descriptor) ERR_MALFORMED_INPUT)
    (asserts! (not (is-attestation-lapsed attestation-hash)) ERR_ATTESTATION_LAPSED)
    
    (let ((validated-descriptor revised-descriptor))
      (map-set attestations 
        { attestation-hash: attestation-hash }
        (merge attestation { descriptor: validated-descriptor })
      )
      (ok true)
    )
  )
)

;; Emergency pause registry (administrator only)
(define-public (toggle-registry-suspension)
  (begin
    (asserts! (is-registry-administrator tx-sender) ERR_ACCESS_DENIED)
    (var-set registry-suspended (not (var-get registry-suspended)))
    (ok (var-get registry-suspended))
  )
)

;; Read-only functions

;; Get attestation info
(define-read-only (retrieve-attestation-info (attestation-hash (buff 32)))
  (map-get? attestations { attestation-hash: attestation-hash })
)

;; Get originator attestation by index
(define-read-only (retrieve-originator-attestation (originator principal) (attestation-index uint))
  (map-get? originator-attestations { originator: originator, attestation-index: attestation-index })
)

;; Get originator attestation count
(define-read-only (retrieve-originator-attestation-tally (originator principal))
  (default-to u0 (get tally (map-get? originator-attestation-tally { originator: originator })))
)

;; Check if certifier is sanctioned
(define-read-only (is-certifier-sanctioned (certifier principal))
  (is-some (map-get? sanctioned-certifiers { certifier: certifier }))
)

;; Get registry statistics
(define-read-only (retrieve-registry-statistics)
  {
    aggregate-attestations: (var-get aggregate-attestations),
    registry-suspended: (var-get registry-suspended),
    registry-administrator: REGISTRY_ADMINISTRATOR
  }
)

;; Batch verification check
(define-read-only (batch-inspect-attestations (attestation-hashes (list 10 (buff 32))))
  (map inspect-attestation-existence attestation-hashes)
)

(define-private (inspect-attestation-existence (attestation-hash (buff 32)))
  {
    hash: attestation-hash,
    exists: (is-some (map-get? attestations { attestation-hash: attestation-hash })),
    certified: (default-to false (get certified (map-get? attestations { attestation-hash: attestation-hash })))
  }
)