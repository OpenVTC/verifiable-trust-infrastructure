//! What `vta-service` 0.87.5 stored of a DID of one context after an administrator
//! of another imported its log, had an entry with its own key added, and realigned
//! the DID's keys: recorded from that version, in the fixture of
//! `signing_as_another_subject`. That version signed the entry with the DID's key,
//! made in `filler`, and put the next key in `shared-ctx`.

/// `(keyspace, key, value)`.
pub(super) const ROWS: &[(&str, &str, &str)] = &[
    (
        "webvh",
        "did:did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example",
        r##"{"contextId":"shared-ctx","createdAt":"2026-12-28T09:38:19.149278Z","did":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","logEntryCount":2,"mnemonic":"","nextFragmentId":2,"portable":true,"preRotationCount":0,"scid":"Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ","serverId":"serverless","updatedAt":"2026-12-28T09:38:20.006406Z"}"##,
    ),
    (
        "webvh",
        "log:did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example",
        r##"{"versionId":"1-QmSPBSW4KRzXxTYYeecjVMvxoNCGm918tEgwD5gG6eBPwd","versionTime":"2026-12-28T09:38:19Z","parameters":{"method":"did:webvh:1.0","scid":"Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ","updateKeys":["z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h"],"portable":true},"state":{"@context":["https://www.w3.org/ns/did/v1","https://www.w3.org/ns/cid/v1"],"alsoKnownAs":["did:scid:vh:1:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ?src=neighbour.example"],"assertionMethod":["did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0"],"authentication":["did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0"],"id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","keyAgreement":["did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1"],"verificationMethod":[{"controller":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0","publicKeyMultibase":"z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h","type":"Multikey"},{"controller":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1","publicKeyMultibase":"z6LSp5XvyggaeUseoKMCTUKT88haZdTpQSusCRA4fLy9Lisa","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-28T09:38:19Z","verificationMethod":"did:key:z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h#z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h","proofPurpose":"assertionMethod","proofValue":"z4be9U12BtofA1NjGahAstsGRy81dw5NXCiJ3fJ1xBBG25DjmES1bQNSzTw4tedv654jUcSWyjQWfZb9mxXzdrRU5"}]}
{"versionId":"2-QmVtrdYBzS3A1dQshdExxMQm5kPBCA8q8Dukwp4rMLX2hg","versionTime":"2026-12-28T09:38:20Z","parameters":{"updateKeys":["z6MkmXVquGqXmKWmmeCcTnLGPZfnV8wC57yb87uUgFWCQYcE"]},"state":{"@context":["https://www.w3.org/ns/did/v1","https://www.w3.org/ns/cid/v1"],"alsoKnownAs":["did:scid:vh:1:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ?src=neighbour.example"],"assertionMethod":["did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0"],"authentication":["did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0","did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#another"],"id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","keyAgreement":["did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1"],"verificationMethod":[{"controller":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0","publicKeyMultibase":"z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h","type":"Multikey"},{"controller":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1","publicKeyMultibase":"z6LSp5XvyggaeUseoKMCTUKT88haZdTpQSusCRA4fLy9Lisa","type":"Multikey"},{"controller":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example","id":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#another","publicKeyMultibase":"z6MkrEVGLPYHhLGBQ25Bh5DXSakRiDpdoj7fdsNZSqYPcUGt","type":"Multikey"}]},"proof":[{"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-28T09:38:20Z","verificationMethod":"did:key:z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h#z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h","proofPurpose":"assertionMethod","proofValue":"z2CU7hFuqR4eV1BhE4Smfy4B7EHPwLPkcTxnXoX45vTKwHtn5gauESHeu5u9UQw7WzZv6w3Jj2gLqN2VQveKUJVSF"}]}
"##,
    ),
    (
        "webvh",
        "scid:did:scid:vh:1:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ",
        r##"{"aliasListed":true,"presented":false,"scidDid":"did:scid:vh:1:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ","webvhDid":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example"}"##,
    ),
    (
        "keys",
        "key:did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0",
        r##"{"contextId":"filler","createdAt":"2026-12-28T09:38:19.146543Z","derivationPath":"m/26'/2'/0'/0'","keyId":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0","keyType":"ed25519","label":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-0","origin":"derived","publicKey":"z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h","seedId":0,"status":"active","updatedAt":"2026-12-28T09:38:19.146543Z"}"##,
    ),
    (
        "keys",
        "key:did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1",
        r##"{"contextId":"filler","createdAt":"2026-12-28T09:38:19.146943Z","derivationPath":"m/26'/2'/0'/1'","keyId":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1","keyType":"x25519","label":"did:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:neighbour.example#key-1","origin":"derived","publicKey":"z6LSp5XvyggaeUseoKMCTUKT88haZdTpQSusCRA4fLy9Lisa","seedId":0,"status":"active","updatedAt":"2026-12-28T09:38:19.146943Z"}"##,
    ),
    (
        "keys",
        "superseded:webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:1-QmSPBSW4KRzXxTYYeecjVMvxoNCGm918tEgwD5gG6eBPwd:QmPksH124zo3pzsJ7AX6L8m6C65UJ9cgHTVN6KkFtfwi9z",
        r##"{"created_at":"2026-12-28T09:38:19.147017Z","derivation_path":"m/26'/2'/0'/0'","hash":"QmPksH124zo3pzsJ7AX6L8m6C65UJ9cgHTVN6KkFtfwi9z","label":"filler signing key","public_key":"z6Mkv2maou52nzNe6xe41EihaQp33ttrFQ2izkF7YeV1918h","role":"update_key","scid":"Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ","seed_id":0,"version_id":"1-QmSPBSW4KRzXxTYYeecjVMvxoNCGm918tEgwD5gG6eBPwd"}"##,
    ),
    (
        "keys",
        "webvh:Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ:2-QmVtrdYBzS3A1dQshdExxMQm5kPBCA8q8Dukwp4rMLX2hg:QmYfhRFo2VMYxpNkCX2Z1CrPyqGjJ3iHfWqAhDaWKWs8c4",
        r##"{"created_at":"2026-12-28T09:38:20.003566Z","derivation_path":"m/26'/2'/1'/3'","hash":"QmYfhRFo2VMYxpNkCX2Z1CrPyqGjJ3iHfWqAhDaWKWs8c4","label":"update key #0","public_key":"z6MkmXVquGqXmKWmmeCcTnLGPZfnV8wC57yb87uUgFWCQYcE","role":"update_key","scid":"Qmc25pVtUhUYG16Acm7kv2siEa95aTv2MqHBsq9LMScqDQ","seed_id":0,"version_id":"2-QmVtrdYBzS3A1dQshdExxMQm5kPBCA8q8Dukwp4rMLX2hg"}"##,
    ),
];
