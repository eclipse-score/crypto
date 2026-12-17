<!-- ----------------------------------------------------------------------------
  Copyright (c) 2026 Contributors to the Eclipse Foundation

  See the NOTICE file(s) distributed with this work for additional
  information regarding copyright ownership.

  This program and the accompanying materials are made available under the
  terms of the Apache License Version 2.0 which is available at
  https://www.apache.org/licenses/LICENSE-2.0

  SPDX-License-Identifier: Apache-2.0
----------------------------------------------------------------------------- -->

# AES-192-GCM — NIST CAVP GCM test vectors

Source: <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes>
Archive: `gcmtestvectors.zip`, files `gcmEncryptExtIV192.rsp` and `gcmDecrypt192.rsp`.

Every record has a 96-bit IV and a 128-bit tag, the only lengths the AES-GCM catalog rows serve.

An accepted record `vectorN` is six files: `*_key.bin`, `*_iv.bin`, `*_aad.bin`, `*_plaintext.bin`, `*_ciphertext.bin` and `*_tag.bin`.
A rejected record `failN` has no `*_plaintext.bin`: decrypting it must report a tag mismatch.
An empty field is an empty file.

### vector1 — gcmEncryptExtIV192.rsp [PTlen = 0, AADlen = 128] Count = 0

No payload, AAD only.

```
KEY        = 41c5da8667ef725220ffe39ae0ac590ac9fca729ab60ada0
IV         = 05ad13a5e2c2ab667e1a6fbc
AAD        = 8b5c124bef6e2f0fe4d8c95cd5fa4cf1
PLAINTEXT  = 
CIPHERTEXT = 
TAG        = 204bdb1bd62154bf08922aaa54eed705
```

### vector2 — gcmEncryptExtIV192.rsp [PTlen = 128, AADlen = 0] Count = 0

One payload block, no AAD.

```
KEY        = fbc0b4c56a714c83217b2d1bcadd2ed2e9efb0dcac6cc19f
IV         = 5f4b43e811da9c470d6a9b01
AAD        = 
PLAINTEXT  = d2ae38c4375954835d75b8e4c2f9bbb4
CIPHERTEXT = 69482957e6be5c54882d00314e0259cf
TAG        = 191e9f29bef63a26860c1e020a21137e
```

### vector3 — gcmEncryptExtIV192.rsp [PTlen = 104, AADlen = 160] Count = 0

Partial payload block and partial AAD block.

```
KEY        = 4bea36ca9c7a5cf6df8f8bb5be1e97647d014bd181d50e28
IV         = bff3d447b453eeb78f3a5650
AAD        = 33b7e18c7d5fd133faadd0ab524b86526e398203
PLAINTEXT  = d4f1053348696176de90c538c6
CIPHERTEXT = 0d9f7cde2614b71ed9c4b93503
TAG        = e88484488bd6470aa5e79b898c93dd28
```

### vector4 — gcmEncryptExtIV192.rsp [PTlen = 408, AADlen = 720] Count = 0

Several payload and AAD blocks, both ending in a partial block.

```
KEY        = 50f5cc5e33774f383235c64e77c502ca6c5d06ab0af6be04
IV         = 9d4c766490224946d91a99a7
AAD        = 4feca4174889298e992b765dfa67d33219f9b23898f8e869b7f1fbf5d71d87b44edd963d1055618b9db7bffe96b7856f3197868d6ce5e755a6c751661773e1def403a4cf036151ecae67b35f2891285420956604ef31c9aab341
PLAINTEXT  = 35df59329eb5fc30c28791164bf9b374df228d2be467414727f457a9dd0f079f7342e23adb06929ce0ad607116ee11718ce320
CIPHERTEXT = 77670f6520a34dfc05819a10f322b30e397473fe51f8274bfb105c2eec37e24951abaef11e73c3c425a8c4b2d8c3ffeb8ed924
TAG        = 5349ef7a70499f2760123c0d5dcf5a6d
```

### vector5 — gcmDecrypt192.rsp [PTlen = 256, AADlen = 384] Count = 3

Decrypt file, accepted record.

```
KEY        = 7555b97c9982d672232877288e46fa56d19cd4d2e7adfa08
IV         = 3143af888ab5ef1a9d69176e
AAD        = cb1229f4d7af864dfaffa15172e0a91d8e5d5fbd960ddf6d8627e5943fa515551687dae9ed49e25559620ac2fe9dfd02
PLAINTEXT  = e139a09df1624066b8772b8ae09d1357bcddab401c7621b876df604cc9be95bd
CIPHERTEXT = ceb7a262f379e81018c19f2927994744aa32f89ff4ea8c125c2f38a28e1eb533
TAG        = a68362e785ec52e65afa8b3be6534847
```

### vector6 — gcmEncryptExtIV192.rsp [PTlen = 0, AADlen = 0] Count = 0

No payload, no AAD.

```
KEY        = aa740abfadcda779220d3b406c5d7ec09a77fe9d94104539
IV         = ab2265b4c168955561f04315
AAD        = 
PLAINTEXT  = 
CIPHERTEXT = 
TAG        = f149e2b5f0adaa9842ca5f45b768a8fc
```

### fail1 — gcmDecrypt192.rsp [PTlen = 0, AADlen = 128] Count = 1

Decrypt file, rejected record without payload.

```
KEY        = 0778c653b8318c16cbe96af79e6fb57a628bb0a5eb65addc
IV         = d901bc5babba7958af15c8b8
AAD        = 303a3c3f74104252abcf89282521cb65
CIPHERTEXT = 
TAG        = d599c2b12f4afa1aeebbdee4c9e3ccf8
FAIL
```

### fail2 — gcmDecrypt192.rsp [PTlen = 408, AADlen = 720] Count = 2

Decrypt file, rejected record with payload.

```
KEY        = bc8df0d3d35c078446ad079368a735f90a500454fe45f4f1
IV         = 321c8322bc60e29b03ca49fd
AAD        = 5e2d8ab06482a8b1c273501d6310495f7cecf6cb512158f0b73da1601f17a42da3b53a745428ed0dde052be6aba7fb3d08d89bcbbdadf7f56626b9c92c0ee894187c1b295e54323aeadb02fb0f9753032a50dc5525462c9c2edb
CIPHERTEXT = 3a5928125f004ebfc9aa7aae93b5e4fbc85f9d55ef89271351262f4a9e151b4649e2999f13833fb22be0e05b6a9744e1615177
TAG        = 5504de49e0db6411f8eabec70ea6920b
FAIL
```
