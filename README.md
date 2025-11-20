# Cryptographic Attestation Registry

A robust Clarity smart contract for managing cryptographic attestations and provenance verification on the Stacks blockchain.

## Overview

The Cryptographic Attestation Registry enables users to store cryptographic hashes of documents or data on-chain, creating immutable proof of existence and ownership. Sanctioned certifiers can then validate these attestations, establishing a trusted verification layer for digital assets.

## Key Features

### Core Functionality
- **Attestation Storage**: Store cryptographic hashes (32-byte buffers) with metadata
- **Certification System**: Authorized certifiers can validate attestations
- **Expiration Management**: Optional time-based expiration for attestations
- **Ownership Tracking**: Each attestation is linked to its originator
- **Batch Operations**: Check multiple attestations in a single call

### Security Features
- **Access Control**: Role-based permissions for administrators and certifiers
- **Emergency Pause**: Administrator can suspend all write operations
- **Input Validation**: Comprehensive validation of hashes, principals, and metadata
- **Expiration Checks**: Automatic validation against expired attestations

## Contract Architecture

### Data Structures

**Attestations Map**
```clarity
{
  originator: principal,
  block-height: uint,
  certified: bool,
  certifier: (optional principal),
  expiration: (optional uint),
  descriptor: (string-utf8 256),
  certification-tally: uint
}
```

**Sanctioned Certifiers Map**
```clarity
{
  sanctioned: bool,
  sanctioned-by: principal,
  block-height: uint
}
```

### Error Codes

| Code | Error | Description |
|------|-------|-------------|
| u100 | ERR_ACCESS_DENIED | Unauthorized access attempt |
| u101 | ERR_ATTESTATION_DUPLICATE | Attestation already exists |
| u102 | ERR_ATTESTATION_ABSENT | Attestation not found |
| u103 | ERR_HASH_MALFORMED | Invalid hash format |
| u104 | ERR_ALREADY_CERTIFIED | Attestation already certified |
| u105 | ERR_ATTESTATION_LAPSED | Attestation has expired |
| u106 | ERR_INVALID_EXPIRATION | Invalid expiration block height |
| u107 | ERR_MALFORMED_INPUT | Invalid input parameters |

## Public Functions

### Write Operations

**store-attestation**
```clarity
(store-attestation (attestation-hash (buff 32)) 
                   (descriptor (string-utf8 256)) 
                   (expiration (optional uint)))
```
Store a new attestation hash with metadata. Returns the attestation hash on success.

**certify-attestation**
```clarity
(certify-attestation (attestation-hash (buff 32)))
```
Certify an attestation (sanctioned certifiers and administrator only).

**sanction-certifier**
```clarity
(sanction-certifier (certifier principal))
```
Grant certification privileges to a principal (administrator only).

**revoke-certifier**
```clarity
(revoke-certifier (certifier principal))
```
Remove certification privileges from a principal (administrator only).

**update-descriptor**
```clarity
(update-descriptor (attestation-hash (buff 32)) 
                   (revised-descriptor (string-utf8 256)))
```
Update attestation metadata (originator only).

**toggle-registry-suspension**
```clarity
(toggle-registry-suspension)
```
Pause/unpause all write operations (administrator only).

### Read Operations

**inspect-attestation**
```clarity
(inspect-attestation (attestation-hash (buff 32)))
```
Check if an attestation exists and retrieve its full details.

**retrieve-attestation-info**
```clarity
(retrieve-attestation-info (attestation-hash (buff 32)))
```
Get raw attestation data from storage.

**retrieve-originator-attestation**
```clarity
(retrieve-originator-attestation (originator principal) (attestation-index uint))
```
Get a specific attestation by originator and index.

**retrieve-originator-attestation-tally**
```clarity
(retrieve-originator-attestation-tally (originator principal))
```
Get total number of attestations created by an originator.

**is-certifier-sanctioned**
```clarity
(is-certifier-sanctioned (certifier principal))
```
Check if a principal has certification privileges.

**retrieve-registry-statistics**
```clarity
(retrieve-registry-statistics)
```
Get global registry statistics (total attestations, suspension status, administrator).

**batch-inspect-attestations**
```clarity
(batch-inspect-attestations (attestation-hashes (list 10 (buff 32))))
```
Check existence and certification status of up to 10 attestations.

## Usage Examples

### Storing an Attestation
```clarity
(contract-call? .attestation-registry store-attestation 
  0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
  u"Medical degree from University XYZ"
  (some u1000000))
```

### Certifying an Attestation
```clarity
(contract-call? .attestation-registry certify-attestation
  0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef)
```

### Checking an Attestation
```clarity
(contract-call? .attestation-registry inspect-attestation
  0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef)
```

## Use Cases

1. **Document Verification**: Prove existence and authenticity of legal documents, certificates, or contracts
2. **Academic Credentials**: Store and verify educational certificates and diplomas
3. **Digital Art Provenance**: Establish ownership and authenticity of digital artwork
4. **Supply Chain**: Track and verify product authenticity and origin
5. **Intellectual Property**: Timestamp and prove creation of patents, trademarks, or copyrights

## Security Considerations

- The contract administrator has significant privileges (pause, certifier management)
- Attestation hashes are permanent and cannot be deleted
- Descriptors can be updated by originators but certification status cannot be reversed
- Expired attestations cannot be certified or inspected
- All operations require the registry to be in an active (non-suspended) state

## Deployment

Deploy the contract to Stacks blockchain. The deploying address becomes the `REGISTRY_ADMINISTRATOR` with full administrative privileges.
