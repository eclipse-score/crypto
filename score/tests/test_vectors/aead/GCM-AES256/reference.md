<!-- ----------------------------------------------------------------------------
  Copyright (c) 2026 Contributors to the Eclipse Foundation

  See the NOTICE file(s) distributed with this work for additional
  information regarding copyright ownership.

  This program and the accompanying materials are made available under the
  terms of the Apache License Version 2.0 which is available at
  https://www.apache.org/licenses/LICENSE-2.0

  SPDX-License-Identifier: Apache-2.0
----------------------------------------------------------------------------- -->

# AES-256-GCM — NIST CAVP GCM test vectors

Source: <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes>
Archive: `gcmtestvectors.zip`, files `gcmEncryptExtIV256.rsp` and `gcmDecrypt256.rsp`.

Every record has a 96-bit IV and a 128-bit tag, the only lengths the AES-GCM catalog rows serve.

An accepted record `vectorN` is six files: `*_key.bin`, `*_iv.bin`, `*_aad.bin`, `*_plaintext.bin`, `*_ciphertext.bin` and `*_tag.bin`.
A rejected record `failN` has no `*_plaintext.bin`: decrypting it must report a tag mismatch.
An empty field is an empty file.

### vector1 — gcmEncryptExtIV256.rsp [PTlen = 0, AADlen = 128] Count = 0

No payload, AAD only.

```
KEY        = 78dc4e0aaf52d935c3c01eea57428f00ca1fd475f5da86a49c8dd73d68c8e223
IV         = d79cf22d504cc793c3fb6c8a
AAD        = b96baa8c1c75a671bfb2d08d06be5f36
PLAINTEXT  = 
CIPHERTEXT = 
TAG        = 3e5d486aa2e30b22e040b85723a06e76
```

### vector2 — gcmEncryptExtIV256.rsp [PTlen = 128, AADlen = 0] Count = 0

One payload block, no AAD.

```
KEY        = 31bdadd96698c204aa9ce1448ea94ae1fb4a9a0b3c9d773b51bb1822666b8f22
IV         = 0d18e06c7c725ac9e362e1ce
AAD        = 
PLAINTEXT  = 2db5168e932556f8089a0622981d017d
CIPHERTEXT = fa4362189661d163fcd6a56d8bf0405a
TAG        = d636ac1bbedd5cc3ee727dc2ab4a9489
```

### vector3 — gcmEncryptExtIV256.rsp [PTlen = 104, AADlen = 160] Count = 0

Partial payload block and partial AAD block.

```
KEY        = 69b458f2644af9020463b40ee503cdf083d693815e2659051ae0d039e606a970
IV         = 8d1da8ab5f91ccd09205944b
AAD        = 036ad5e5494ef817a8af2f5828784a4bfedd1653
PLAINTEXT  = f3e0e09224256bf21a83a5de8d
CIPHERTEXT = c0a62d77e6031bfdc6b13ae217
TAG        = a794a9aaee48cd92e47761bf1baff0af
```

### vector4 — gcmEncryptExtIV256.rsp [PTlen = 408, AADlen = 720] Count = 0

Several payload and AAD blocks, both ending in a partial block.

```
KEY        = 148579a3cbca86d5520d66c0ec71ca5f7e41ba78e56dc6eebd566fed547fe691
IV         = b08a5ea1927499c6ecbfd4e0
AAD        = e4f963f015ffbb99ee3349bbaf7e8e8e6c2a71c230a48f9d59860a29091d2747e01a5ca572347e247d25f56ba7ae8e05cde2be3c97931292c02370208ecd097ef692687fecf2f419d3200162a6480a57dad408a0dfeb492e2c5d
PLAINTEXT  = 9d0b15fdf1bd595f91f8b3abc0f7dec927dfd4799935a1795d9ce00c9b879434420fe42c275a7cd7b39d638fb81ca52b49dc41
CIPHERTEXT = 2097e372950a5e9383c675e89eea1c314f999159f5611344b298cda45e62843716f215f82ee663919c64002a5c198d7878fd3f
TAG        = adbecdb0d5c2224d804d2886ff9a5760
```

### vector5 — gcmDecrypt256.rsp [PTlen = 256, AADlen = 384] Count = 0

Decrypt file, accepted record.

```
KEY        = 42f6c25159b8655380f052dd5dad180e76813b60eb813665c5015f26cf32e8f1
IV         = 7248a5ed48f4f1b4a9db3826
AAD        = 8e3c74f127dbfe29ac4de0a7c3240ee8aa8d38a82f38ad6b480236c8cd4232057a5502e936bfe22225830fa195a8afce
PLAINTEXT  = 9a329cb45b0093e9c00615137dd7dbd1f8b525999af3bfc222315f41817717a7
CIPHERTEXT = 26325c3463813a7d59d184a330ef80959637fa6db4f5db3062d3d2ec7e32d82a
TAG        = 4f39c63d4f215d5b39a58853d3842175
```

### vector6 — gcmEncryptExtIV256.rsp [PTlen = 0, AADlen = 0] Count = 0

No payload, no AAD.

```
KEY        = b52c505a37d78eda5dd34f20c22540ea1b58963cf8e5bf8ffa85f9f2492505b4
IV         = 516c33929df5a3284ff463d7
AAD        = 
PLAINTEXT  = 
CIPHERTEXT = 
TAG        = bdc1ac884d332457a1d2664f168c76f0
```

### fail1 — gcmDecrypt256.rsp [PTlen = 0, AADlen = 128] Count = 4

Decrypt file, rejected record without payload.

```
KEY        = 2c392a5eb1a9c705371beda3a901c7c61dca4d93b4291de1dd0dd15ec11ffc45
IV         = 0723fb84a08f4ea09841f32a
AAD        = 140be561b6171eab942c486a94d33d43
CIPHERTEXT = 
TAG        = aa0e1c9b57975bfc91aa137231977d2c
FAIL
```

### fail2 — gcmDecrypt256.rsp [PTlen = 408, AADlen = 720] Count = 0

Decrypt file, rejected record with payload.

```
KEY        = e36aca93414b13f5313e76a7244588ee116551d1f34c32859166f2eb0ac1a9b7
IV         = e9e701b1ccef6bddd03391d8
AAD        = 6a08fe6e55a08f283cec4c4b37676e770f402af6102f548ad473ec6236da764f7076ffd41bbd9611b439362d899682b7b0f839fc5a68d9df54afd1e2b3c4e7d072454ee27111d52193d28b9c4f925d2a8b451675af39191a2cba
CIPHERTEXT = 5b059ac6733b6de0e8cf5b88b7301c02c993426f71bb12abf692e9deeacfac1ff1644c87d4df130028f515f0feda636309a24d
TAG        = 43c7c9c93cc265fc8e192000e0417b5b
FAIL
```
