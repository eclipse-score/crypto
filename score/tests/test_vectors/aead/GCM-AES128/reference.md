<!-- ----------------------------------------------------------------------------
  Copyright (c) 2026 Contributors to the Eclipse Foundation

  See the NOTICE file(s) distributed with this work for additional
  information regarding copyright ownership.

  This program and the accompanying materials are made available under the
  terms of the Apache License Version 2.0 which is available at
  https://www.apache.org/licenses/LICENSE-2.0

  SPDX-License-Identifier: Apache-2.0
----------------------------------------------------------------------------- -->

# AES-128-GCM — NIST CAVP GCM test vectors

Source: <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes>
Archive: `gcmtestvectors.zip`, files `gcmEncryptExtIV128.rsp` and `gcmDecrypt128.rsp`.

Every record has a 96-bit IV and a 128-bit tag, the only lengths the AES-GCM catalog rows serve.

An accepted record `vectorN` is six files: `*_key.bin`, `*_iv.bin`, `*_aad.bin`, `*_plaintext.bin`, `*_ciphertext.bin` and `*_tag.bin`.
A rejected record `failN` has no `*_plaintext.bin`: decrypting it must report a tag mismatch.
An empty field is an empty file.

### vector1 — gcmEncryptExtIV128.rsp [PTlen = 0, AADlen = 128] Count = 0

No payload, AAD only.

```
KEY        = 77be63708971c4e240d1cb79e8d77feb
IV         = e0e00f19fed7ba0136a797f3
AAD        = 7a43ec1d9c0a5a78a0b16533a6213cab
PLAINTEXT  = 
CIPHERTEXT = 
TAG        = 209fcc8d3675ed938e9c7166709dd946
```

### vector2 — gcmEncryptExtIV128.rsp [PTlen = 128, AADlen = 0] Count = 0

One payload block, no AAD.

```
KEY        = 7fddb57453c241d03efbed3ac44e371c
IV         = ee283a3fc75575e33efd4887
AAD        = 
PLAINTEXT  = d5de42b461646c255c87bd2962d3b9a2
CIPHERTEXT = 2ccda4a5415cb91e135c2a0f78c9b2fd
TAG        = b36d1df9b9d5e596f83e8b7f52971cb3
```

### vector3 — gcmEncryptExtIV128.rsp [PTlen = 104, AADlen = 160] Count = 0

Partial payload block and partial AAD block.

```
KEY        = fe0121f42e599f88ff02a985403e19bb
IV         = 3bb9eb7724cbe1943d43de21
AAD        = 2662d895035b6519f3510eae0faa3900ad23cfdf
PLAINTEXT  = fd331ca8646091c29f21e5f0a1
CIPHERTEXT = 59fe29b07b0de8d869efbbd9b4
TAG        = d24c3e9c1c73c0af1097e26061c857de
```

### vector4 — gcmEncryptExtIV128.rsp [PTlen = 408, AADlen = 720] Count = 0

Several payload and AAD blocks, both ending in a partial block.

```
KEY        = 2c1f21cf0f6fb3661943155c3e3d8492
IV         = 23cb5ff362e22426984d1907
AAD        = 5d3624879d35e46849953e45a32a624d6a6c536ed9857c613b572b0333e701557a713e3f010ecdf9a6bd6c9e3e44b065208645aff4aabee611b391528514170084ccf587177f4488f33cfb5e979e42b6e1cfc0a60238982a7aec
PLAINTEXT  = 42f758836986954db44bf37c6ef5e4ac0adaf38f27252a1b82d02ea949c8a1a2dbc0d68b5615ba7c1220ff6510e259f06655d8
CIPHERTEXT = 81824f0e0d523db30d3da369fdc0d60894c7a0a20646dd015073ad2732bd989b14a222b6ad57af43e1895df9dca2a5344a62cc
TAG        = 57a3ee28136e94c74838997ae9823f3a
```

### vector5 — gcmDecrypt128.rsp [PTlen = 256, AADlen = 384] Count = 0

Decrypt file, accepted record.

```
KEY        = 8453cf505f22445634b18680c1f6b0f3
IV         = fab8e5ce90102286182ef690
AAD        = ff76d2210f2caec37490a19352c3945be1c5facb89cb3e9947754cade47ec932d95c88d7d2299a8b6db76b5144ab9516
PLAINTEXT  = e4abb4773f5cc51c9df6322612d75f70696c17733ce41e22427250ae61fd90d3
CIPHERTEXT = 5475442af3ba2bd865ae082bc5e92ad7f42cd84b8c64daadcf18f0d4863b6172
TAG        = 972a7e85787ba26c626db1a1e7c13acb
```

### vector6 — gcmEncryptExtIV128.rsp [PTlen = 0, AADlen = 0] Count = 0

No payload, no AAD.

```
KEY        = 11754cd72aec309bf52f7687212e8957
IV         = 3c819d9a9bed087615030b65
AAD        = 
PLAINTEXT  = 
CIPHERTEXT = 
TAG        = 250327c674aaf477aef2675748cf6971
```

### fail1 — gcmDecrypt128.rsp [PTlen = 0, AADlen = 128] Count = 0

Decrypt file, rejected record without payload.

```
KEY        = d1f6af919cde85661208bdce0c27cb22
IV         = 898c6929b435017bf031c3c5
AAD        = 7c5faa40e636bbc91107e68010c92b9f
CIPHERTEXT = 
TAG        = ae45f11777540a2caeb128be8092468a
FAIL
```

### fail2 — gcmDecrypt128.rsp [PTlen = 408, AADlen = 720] Count = 2

Decrypt file, rejected record with payload.

```
KEY        = 1986310c725ac94ecfe6422e75fc3ee7
IV         = 93ec4214fa8e6dc4e3afc775
AAD        = e80b88e62c49c958b5e0b8b54f532d9ff6aa84c8a40132e93e55b59fc24e8decf28463139f155d1e8ce4ee76aaeefcd245baa0fc519f83a5fb9ad9aa40c4b21126013f576c4272c2cb136c8fd091cc4539877a5d1e72d607f960
CIPHERTEXT = b178ec72f85a311ac4168f42a4b2c23113fbea4b85f4b9dabb74e143eb1b8b0a361e0243edfd365b90d5b325950df0ada058f9
TAG        = 8b347853f11d75e81e8a95010be81f17
FAIL
```
