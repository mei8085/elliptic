/* eslint-disable */
// Interoperability fixtures for test/ecdsa-interop-test.js.
//
// Generated offline with an independent cryptographic implementation
// (Python `cryptography`, OpenSSL backend) and checked in as static data.
// Nothing in this file is produced by this library at test time.
//
// Per curve:
//   bits / coordBytes               field size and coordinate octet length
//   order                           group order, hex, for value-range checks
//   signer.scalar / signer.point    test private scalar and matching
//                                   uncompressed point (04 || X || Y)
//   signer.publicKeyPem             SPKI encoding of that public key
//   signer.privateKeyPem            PKCS#8 test-only key, used solely to
//                                   ask the independent implementation for a
//                                   live signature; not a real secret
//   stranger.point / .publicKeyPem  unrelated key pair on the same curve
//   vectors[]                       per message, one DER signature with low
//                                   s and one with high s; `r`/`s` are the
//                                   integer values decoded from `der`
//
// These are fixed test vectors. Do not regenerate during a test run.
module.exports = {
  "p192": {
    "bits": 192,
    "coordBytes": 24,
    "order": "ffffffffffffffffffffffff99def836146bc9b1b4d22831",
    "signer": {
      "scalar": "eb9b5f0a7a7d782bd36a028f8971062dd44caf30e61db49f",
      "point": "042e65e0e32afcbb21b6a5ca4abe0219bf8e18ca17ccc5f5e2733d0b45d1b92a67e9e675a224cc7917346c1ff8a38d8401",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAELmXg4yr8uyG2pcpKvgIZv44YyhfM\nxfXicz0LRdG5Kmfp5nWiJMx5FzRsH/ijjYQB\n-----END PUBLIC KEY-----\n",
      "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMG8CAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQEEVTBTAgEBBBjrm18Ken14K9NqAo+J\ncQYt1EyvMOYdtJ+hNAMyAAQuZeDjKvy7Ibalykq+Ahm/jhjKF8zF9eJzPQtF0bkq\nZ+nmdaIkzHkXNGwf+KONhAE=\n-----END PRIVATE KEY-----\n"
    },
    "stranger": {
      "scalar": "30194da7ccecfe3503add05db53dd4012a83e19ef6816c47",
      "point": "04fa7b2e9d81e7de05dba6dd90c8ea0ff536c95edecf5e9fe18342f72f526be286a2d7254616a0e45a23e1f8cb6a407398",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMEkwEwYHKoZIzj0CAQYIKoZIzj0DAQEDMgAE+nsunYHn3gXbpt2QyOoP9TbJXt7P\nXp/hg0L3L1Jr4oai1yVGFqDkWiPh+MtqQHOY\n-----END PUBLIC KEY-----\n"
    },
    "vectors": [
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "3036021900d2d5489cbe157ca7a86e43bbde700c4cc0492bee7e22c43c021900ef0abe09d35c15e79835adf6ce932fb12dc20e5e18503ca3",
        "r": "d2d5489cbe157ca7a86e43bbde700c4cc0492bee7e22c43c",
        "s": "ef0abe09d35c15e79835adf6ce932fb12dc20e5e18503ca3",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "3034021815987f1bad6fbfb81a639f5e76ead29f39baa287f97168d60218650b9bbecc9933008b64355d39afea92f7721a8f7f09c951",
        "r": "15987f1bad6fbfb81a639f5e76ead29f39baa287f97168d6",
        "s": "650b9bbecc9933008b64355d39afea92f7721a8f7f09c951",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3035021900abc039e783fc713d75182a46951d5ec2f4c3c8b750dd527302183046fa8f138c6a55b1b034febb4c2a7af75ca4389ede77a3",
        "r": "abc039e783fc713d75182a46951d5ec2f4c3c8b750dd5273",
        "s": "3046fa8f138c6a55b1b034febb4c2a7af75ca4389ede77a3",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3035021861e005c6bfa540ca3a0d3c7eb2531191b94971201862031b0219008db793652460d1becfeee7ed11d7eba590e27d3e63d83e16",
        "r": "61e005c6bfa540ca3a0d3c7eb2531191b94971201862031b",
        "s": "8db793652460d1becfeee7ed11d7eba590e27d3e63d83e16",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "303502185586a304cb8839881104099eafde11612300ad92e54ec2a40219008f5f98cf1a9b1737c140eb9e90638f998c7355160bda0a7d",
        "r": "5586a304cb8839881104099eafde11612300ad92e54ec2a4",
        "s": "8f5f98cf1a9b1737c140eb9e90638f998c7355160bda0a7d",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "3035021900802a8941566c892f04039c8354eed191ade25427cdb197e0021871807c9f26b8e4cf9d2140959b556cccb58639ce21dd8b4c",
        "r": "802a8941566c892f04039c8354eed191ade25427cdb197e0",
        "s": "71807c9f26b8e4cf9d2140959b556cccb58639ce21dd8b4c",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": false
      }
    ]
  },
  "p224": {
    "bits": 224,
    "coordBytes": 28,
    "order": "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
    "signer": {
      "scalar": "f31fa7f2cbcfee11ab67f89da3d9207c61d8dedc44e8c999b296c642",
      "point": "0424456dba48fe41c7df21905ae3ae1ed9d030f3d019af24f76e66687c7a464d87082ae43b4ac79a1c7e4ae6166ed16b8c4632996a5428e9fb",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nME4wEAYHKoZIzj0CAQYFK4EEACEDOgAEJEVtukj+QcffIZBa464e2dAw89AZryT3\nbmZofHpGTYcIKuQ7SseaHH5K5hZu0WuMRjKZalQo6fs=\n-----END PUBLIC KEY-----\n",
      "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMHgCAQAwEAYHKoZIzj0CAQYFK4EEACEEYTBfAgEBBBzzH6fyy8/uEatn+J2j2SB8\nYdje3EToyZmylsZCoTwDOgAEJEVtukj+QcffIZBa464e2dAw89AZryT3bmZofHpG\nTYcIKuQ7SseaHH5K5hZu0WuMRjKZalQo6fs=\n-----END PRIVATE KEY-----\n"
    },
    "stranger": {
      "scalar": "9b3aca3b201b930823131c3a647761d6b3ea0b1535601472653d695f",
      "point": "041efe852a0b8461cb112707e80e7f8579c77da4c06d9156267fe24ada45f879bfeb8931b3a3a5d60297b816b51ee31b66762272bf32555c3a",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nME4wEAYHKoZIzj0CAQYFK4EEACEDOgAEHv6FKguEYcsRJwfoDn+Fecd9pMBtkVYm\nf+JK2kX4eb/riTGzo6XWApe4FrUe4xtmdiJyvzJVXDo=\n-----END PUBLIC KEY-----\n"
    },
    "vectors": [
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "303c021c6f9e8c07e9fc4e34360e2dbe89266734eea77b86afef4107911787c0021c23ed617c259512899aaf04af467bd3865f9906690d4e178dbd35c15a",
        "r": "6f9e8c07e9fc4e34360e2dbe89266734eea77b86afef4107911787c0",
        "s": "23ed617c259512899aaf04af467bd3865f9906690d4e178dbd35c15a",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "303e021d00d93c67d00eb57e5ed1f84fa956abc3f903064700d98984e80ef98ae6021d00f850dc0c89f0bea433cfb9f7b62d355cf1ba3578ec0b6d060d42e611",
        "r": "d93c67d00eb57e5ed1f84fa956abc3f903064700d98984e80ef98ae6",
        "s": "f850dc0c89f0bea433cfb9f7b62d355cf1ba3578ec0b6d060d42e611",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "303d021c7bd68ce308b64603a65aa2caeb843cb8950d0aad4d81bb1e0b5347db021d00a285415f921b832c5765818aed7332d242940a92f7b329473e2bdb37",
        "r": "7bd68ce308b64603a65aa2caeb843cb8950d0aad4d81bb1e0b5347db",
        "s": "a285415f921b832c5765818aed7332d242940a92f7b329473e2bdb37",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "303c021c3cf4b3bb0ecb08379483536a27a1af547768d4d4726822e619952f80021c27fc9768c4c014558f4972bb57cb973f9267b9176f6f35e5d6cffce5",
        "r": "3cf4b3bb0ecb08379483536a27a1af547768d4d4726822e619952f80",
        "s": "27fc9768c4c014558f4972bb57cb973f9267b9176f6f35e5d6cffce5",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "303d021d0084fd4e85d5bdb16833e05d41691def487ec23cefb5aed78afbcd3ad5021c232835da3779072af6c28517e3994fbf007889982ad16e88637701d5",
        "r": "84fd4e85d5bdb16833e05d41691def487ec23cefb5aed78afbcd3ad5",
        "s": "232835da3779072af6c28517e3994fbf007889982ad16e88637701d5",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "303e021d00c0026f611066b33f6808ee376af051bebfd72dffca18e913fb208965021d00a099ac5d6c03aa256b69cd768499f259126871255a02c689b265922f",
        "r": "c0026f611066b33f6808ee376af051bebfd72dffca18e913fb208965",
        "s": "a099ac5d6c03aa256b69cd768499f259126871255a02c689b265922f",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": false
      }
    ]
  },
  "p256": {
    "bits": 256,
    "coordBytes": 32,
    "order": "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "signer": {
      "scalar": "74fa1612562dda2f787ddf41ac8ecbdc5f30ea341daf7b527232bad4c544046f",
      "point": "04ad8732d279cca9a29fcc5c6c01528f2bac67fe4646b7a2c983f80b4680d29e4a86c0abdd7c74a71f5f34a40eaea41fefd5b5ae90d25a9704057f521b1126f2d9",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErYcy0nnMqaKfzFxsAVKPK6xn/kZG\nt6LJg/gLRoDSnkqGwKvdfHSnH180pA6upB/v1bWukNJalwQFf1IbESby2Q==\n-----END PUBLIC KEY-----\n",
      "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdPoWElYt2i94fd9B\nrI7L3F8w6jQdr3tScjK61MVEBG+hRANCAASthzLSecypop/MXGwBUo8rrGf+Rka3\nosmD+AtGgNKeSobAq918dKcfXzSkDq6kH+/Vta6Q0lqXBAV/UhsRJvLZ\n-----END PRIVATE KEY-----\n"
    },
    "stranger": {
      "scalar": "0c843424e3fcdfaaf54ca3b9d3beec020075b700cd4e0051f78ca4d1fcbc37aa",
      "point": "043ac0a31887461a41e044fd3cb868d07d21c350ac0b5f3da3fd54b5fe65126eddee5cd527df3b28cb8c1d3ebdc54a63179a9e348133698968177e77245872418f",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOsCjGIdGGkHgRP08uGjQfSHDUKwL\nXz2j/VS1/mUSbt3uXNUn3zsoy4wdPr3FSmMXmp40gTNpiWgXfnckWHJBjw==\n-----END PUBLIC KEY-----\n"
    },
    "vectors": [
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "304402201b7d82e58718c4e937c500967754d8f642ff433300217071fe8d762e9b219a42022041649be1f2951586f89f33955bc28753daa8b0eefbd3c5e4ff0dcc2eb92a24ac",
        "r": "1b7d82e58718c4e937c500967754d8f642ff433300217071fe8d762e9b219a42",
        "s": "41649be1f2951586f89f33955bc28753daa8b0eefbd3c5e4ff0dcc2eb92a24ac",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "304502206f3b90361b13a312c2a12eb7607a290fcea73e62c67f8bdcd0983945ecd88bcd022100b7fe61bc9b8f4d3932dcb9a80f35c995f9dd31acbe0653d9b5652730251bf563",
        "r": "6f3b90361b13a312c2a12eb7607a290fcea73e62c67f8bdcd0983945ecd88bcd",
        "s": "b7fe61bc9b8f4d3932dcb9a80f35c995f9dd31acbe0653d9b5652730251bf563",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3045022100c16da587ffdee3cf77190c077bce2b80194acdb17f0b3fafc04637dd243f8d370220434f6136d3a2666981e99696cb1a3287e72d65575d806209c84120f12ca3b836",
        "r": "c16da587ffdee3cf77190c077bce2b80194acdb17f0b3fafc04637dd243f8d37",
        "s": "434f6136d3a2666981e99696cb1a3287e72d65575d806209c84120f12ca3b836",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3045022009474ee08c749cb1eb0c655a2019e66f1a3d6599a21cf5cc4b0b72456b9fb1b2022100da488a0dc28aebf5fba9ae2e3c4857a114d3eedef44a6b29c336321fb70cef1b",
        "r": "9474ee08c749cb1eb0c655a2019e66f1a3d6599a21cf5cc4b0b72456b9fb1b2",
        "s": "da488a0dc28aebf5fba9ae2e3c4857a114d3eedef44a6b29c336321fb70cef1b",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "3045022100883e599488a8be6c9ca83555c3b3bc489a551d236836c15f81107f048a302ece02201b8a877b93ddb9f19ae6f32b4b309a8ecd999967b29b45e61e2b9da8b5502afa",
        "r": "883e599488a8be6c9ca83555c3b3bc489a551d236836c15f81107f048a302ece",
        "s": "1b8a877b93ddb9f19ae6f32b4b309a8ecd999967b29b45e61e2b9da8b5502afa",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "304502206df9156972bc07da55693a9288b04265251f7583729525d2de86a4e4b5d0c5ad022100af9e1683d1e52e6c9366c82ba39bbb821e655133610129bc62628a5f7252326a",
        "r": "6df9156972bc07da55693a9288b04265251f7583729525d2de86a4e4b5d0c5ad",
        "s": "af9e1683d1e52e6c9366c82ba39bbb821e655133610129bc62628a5f7252326a",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      }
    ]
  },
  "p384": {
    "bits": 384,
    "coordBytes": 48,
    "order": "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    "signer": {
      "scalar": "b9552c5ce491be6ded7181b3df4579d796ec2a7594f262c6edb83e96049958313748b1cb8cd773688de675244048c97f",
      "point": "04b84e6b9530fecb121465f2c65f1b6f1a7a127a5c9ae3adbcc29ca37d7162c4d08861ed8a5328e1691e34968cfd0f2518967a6521950030e06f8f8eb891b1382b432f28a3a66149a8c5d263d4a6c50c5be4a18ed9add1d146265c44d16cb67f97",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEuE5rlTD+yxIUZfLGXxtvGnoSelya4628\nwpyjfXFixNCIYe2KUyjhaR40loz9DyUYlnplIZUAMOBvj464kbE4K0MvKKOmYUmo\nxdJj1KbFDFvkoY7ZrdHRRiZcRNFstn+X\n-----END PUBLIC KEY-----\n",
      "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDC5VSxc5JG+be1xgbPf\nRXnXluwqdZTyYsbtuD6WBJlYMTdIscuM13NojeZ1JEBIyX+hZANiAAS4TmuVMP7L\nEhRl8sZfG28aehJ6XJrjrbzCnKN9cWLE0Ihh7YpTKOFpHjSWjP0PJRiWemUhlQAw\n4G+PjriRsTgrQy8oo6ZhSajF0mPUpsUMW+Shjtmt0dFGJlxE0Wy2f5c=\n-----END PRIVATE KEY-----\n"
    },
    "stranger": {
      "scalar": "504a6c17e129cce6cdeaf7b14e4442286526ec54be0cdc3c027d0a04c34ea9cbd376e3245d6bd8e983e2cfb7b1e9e962",
      "point": "04f18a715a70a11422921d30228ed67aa777f9f0a2a7ab2a3e5415b6cf957a5f8049b85de1c1ffe8e5bf38eef96635cbea2897e584a983062f701e81b0208b06297ac60aa1c96773fa78baf3fba75d8ae684afc12892feeba33e4b168068ff75a1",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE8YpxWnChFCKSHTAijtZ6p3f58KKnqyo+\nVBW2z5V6X4BJuF3hwf/o5b847vlmNcvqKJflhKmDBi9wHoGwIIsGKXrGCqHJZ3P6\neLrz+6ddiuaEr8Eokv7roz5LFoBo/3Wh\n-----END PUBLIC KEY-----\n"
    },
    "vectors": [
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "306502304768c7100d3009df03ccfd76a62f418488d71834d79559a26d3ac3e01180d1673224ef708532c856003c72e05970b0d00231008a1f667fc1d7837a1694b2b4350ded73c329919554b2d45e4606c5515d0481913fb94064e7726fbab31e1fbd52e95c39",
        "r": "4768c7100d3009df03ccfd76a62f418488d71834d79559a26d3ac3e01180d1673224ef708532c856003c72e05970b0d0",
        "s": "8a1f667fc1d7837a1694b2b4350ded73c329919554b2d45e4606c5515d0481913fb94064e7726fbab31e1fbd52e95c39",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "3065023100d6aaf3c0502c6b468b2c98825d881661c06d1852d903cb5180935b06f108f80827e540c51c15651818a19776c57510f002306fc73196e4338709873dd8ae653a785de6350cc97da36772a225c96c47e429c9157a64b82e8b0832db9ed98671f2289e",
        "r": "d6aaf3c0502c6b468b2c98825d881661c06d1852d903cb5180935b06f108f80827e540c51c15651818a19776c57510f0",
        "s": "6fc73196e4338709873dd8ae653a785de6350cc97da36772a225c96c47e429c9157a64b82e8b0832db9ed98671f2289e",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": true
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "306502300acb845fb458ab849d4119a757e39d1f6999d432d28e09b48919a10cfebfe981b32e8967534f34570e0b2685781d0146023100b55e6ddb07bc3cfb6d206727fd5ca6ed120638aed02fdb54cf8915deeaa026fe5b0cdb1d798ba3eae0e16c8e22f12dda",
        "r": "acb845fb458ab849d4119a757e39d1f6999d432d28e09b48919a10cfebfe981b32e8967534f34570e0b2685781d0146",
        "s": "b55e6ddb07bc3cfb6d206727fd5ca6ed120638aed02fdb54cf8915deeaa026fe5b0cdb1d798ba3eae0e16c8e22f12dda",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3064023052e62b236a5f3241dc77aac7323853772de3a01c353a479fd7a97478a798f1ce30e4b2f8a677266992d5950a6464424002304d3c5d0c8895c17413a75bb7c450d611981e43f186f0811b4c82a10a7dd6f2984f66f14897a2325b6b977bd8fb810879",
        "r": "52e62b236a5f3241dc77aac7323853772de3a01c353a479fd7a97478a798f1ce30e4b2f8a677266992d5950a64644240",
        "s": "4d3c5d0c8895c17413a75bb7c450d611981e43f186f0811b4c82a10a7dd6f2984f66f14897a2325b6b977bd8fb810879",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "3066023100eb1f8c798fd2ec8108328635584ad141e5dd4ed033a04c901dacc0958aadeb72dab45709f3e4c57c41f0fea5531e42390231009a0ab7b6b035cf3c3171110eded2b452d47fa0fb4697e7dac58ab447046d5e6cf4d8a67cccfd9dd8f749264fe652e471",
        "r": "eb1f8c798fd2ec8108328635584ad141e5dd4ed033a04c901dacc0958aadeb72dab45709f3e4c57c41f0fea5531e4239",
        "s": "9a0ab7b6b035cf3c3171110eded2b452d47fa0fb4697e7dac58ab447046d5e6cf4d8a67cccfd9dd8f749264fe652e471",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "3064023065fbb592ee9dc35611ea7ad12617dbde83fd964074b8e2efbfe4dd78ec57752fe02545c3c37e90e55b45e216e64a22150230481bad7a44a646db92b04e6da1edf7d8dcc5990395ec28d760638b0299244c720f980c0f2e29f7835887dcc5918f22a2",
        "r": "65fbb592ee9dc35611ea7ad12617dbde83fd964074b8e2efbfe4dd78ec57752fe02545c3c37e90e55b45e216e64a2215",
        "s": "481bad7a44a646db92b04e6da1edf7d8dcc5990395ec28d760638b0299244c720f980c0f2e29f7835887dcc5918f22a2",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": true
      }
    ]
  },
  "p521": {
    "bits": 521,
    "coordBytes": 66,
    "order": "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    "signer": {
      "scalar": "003c824a8cc63656e1b9716a6d26048309ad78b14a3e15b6265e587cdbe979b5f6c38713905fd78453d7f67724a99ba201296e3d70e0c2e6b7dbbe8aba03818ca970",
      "point": "0400a59d600676a475d5c10fafbb0816c399749f426b229d3f9720959ddd8fb4f2a2b30d996e2970dccfcf286e79f2bc2342c3612f1bbea874c2eec822a5bd7397e3f900a7462aa670f76920f52ecd16609d28c4ff2c3694b83c6618e901d3f61a53ba61db78cb151c337f598af697bdc9e0aec3ecfd4f511e0b3b07d56c21d39076159f28",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQApZ1gBnakddXBD6+7CBbDmXSfQmsi\nnT+XIJWd3Y+08qKzDZluKXDcz88obnnyvCNCw2EvG76odMLuyCKlvXOX4/kAp0Yq\npnD3aSD1Ls0WYJ0oxP8sNpS4PGYY6QHT9hpTumHbeMsVHDN/WYr2l73J4K7D7P1P\nUR4LOwfVbCHTkHYVnyg=\n-----END PUBLIC KEY-----\n",
      "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAPIJKjMY2VuG5cWpt\nJgSDCa14sUo+FbYmXlh82+l5tfbDhxOQX9eEU9f2dySpm6IBKW49cODC5rfbvoq6\nA4GMqXChgYkDgYYABAClnWAGdqR11cEPr7sIFsOZdJ9CayKdP5cglZ3dj7TyorMN\nmW4pcNzPzyhuefK8I0LDYS8bvqh0wu7IIqW9c5fj+QCnRiqmcPdpIPUuzRZgnSjE\n/yw2lLg8ZhjpAdP2GlO6Ydt4yxUcM39ZivaXvcngrsPs/U9RHgs7B9VsIdOQdhWf\nKA==\n-----END PRIVATE KEY-----\n"
    },
    "stranger": {
      "scalar": "01e5e68d5f122dd6033fe5db73c72349796c9042ec041bc06a9d15a1b8e15e5d4db8a0c8a3d229271ee7af5313c3aabf72f56ec25d75ea51feed9dc446c47bbb6deb",
      "point": "04014ec22d1b32aff78f1825404dc2728e7cac52c2c206bfa14ea365254c71052fb2c4e3955a6ca22ba6a071080eb70bfa314a68b53277286c88416d3737262d39ea040139817a65d1b0a352a0616549708aad2538eaf33767fb2cdb4319b9619ead9632213774d25765931dff3d85948a83739edfe5a4038f24472f8bc99a74465ea18ac7",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQBTsItGzKv948YJUBNwnKOfKxSwsIG\nv6FOo2UlTHEFL7LE45VabKIrpqBxCA63C/oxSmi1MncobIhBbTc3Ji056gQBOYF6\nZdGwo1KgYWVJcIqtJTjq8zdn+yzbQxm5YZ6tljIhN3TSV2WTHf89hZSKg3Oe3+Wk\nA48kRy+LyZp0Rl6hisc=\n-----END PUBLIC KEY-----\n"
    },
    "vectors": [
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "308188024200cc4f0fd0a3234c8ec6fd62a64877fa052eb9c7d257f42ca74035c9e0704da79239901992277de3994e9045ffece183f93258d8b402f1819390b03dbf6e52540224024201142ae21c725276998ac73a342c3ff48ac7cbab39a7c9c648cfce3057819d82c3123dbfb11ac2a5fd6a1fff501f2c9f224f8f08cb6decee73546df19fb460326d07",
        "r": "cc4f0fd0a3234c8ec6fd62a64877fa052eb9c7d257f42ca74035c9e0704da79239901992277de3994e9045ffece183f93258d8b402f1819390b03dbf6e52540224",
        "s": "1142ae21c725276998ac73a342c3ff48ac7cbab39a7c9c648cfce3057819d82c3123dbfb11ac2a5fd6a1fff501f2c9f224f8f08cb6decee73546df19fb460326d07",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "308188024201c1171261ce68ccb58762c26cbfc8955b717b0c4bd8d8e741f8c06552dabcef37f0c25309a454124e31d04516568eeb5f316d6296ccdd4223bca870bedb856cbb4d024200c5e565fdd8aa1f18f9b87548ff4a149e8114ab17cc2e8bfac0f646f978cfedbd403f4e2fbc54c2faeaeb0759f106a434b6aa170d461db867ddb0063655595f2b68",
        "r": "1c1171261ce68ccb58762c26cbfc8955b717b0c4bd8d8e741f8c06552dabcef37f0c25309a454124e31d04516568eeb5f316d6296ccdd4223bca870bedb856cbb4d",
        "s": "c5e565fdd8aa1f18f9b87548ff4a149e8114ab17cc2e8bfac0f646f978cfedbd403f4e2fbc54c2faeaeb0759f106a434b6aa170d461db867ddb0063655595f2b68",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "308188024201cc538b077204ab320a3b9e0aaf3a9bbba791f9ddf5525f38db25f95af35e0936cb5e05f733d0261de3d6e59acad78f44bd3f5e8959643a381275d173201a27ef22024201b8f692a1719c26bf3669ae73615a3cbdc53b1e1a009628a2a34d128cfeee4cf480232b923c6552013445047077bd1f149f68ed8fa19c08b3e25bc84f27dc309903",
        "r": "1cc538b077204ab320a3b9e0aaf3a9bbba791f9ddf5525f38db25f95af35e0936cb5e05f733d0261de3d6e59acad78f44bd3f5e8959643a381275d173201a27ef22",
        "s": "1b8f692a1719c26bf3669ae73615a3cbdc53b1e1a009628a2a34d128cfeee4cf480232b923c6552013445047077bd1f149f68ed8fa19c08b3e25bc84f27dc309903",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3081870242012f0c8e9ccf2b45f9d36a8904b72ee3cffea7549ec69accaf48cec8e93e707d0aa10939423d5c25360b7109470da70a56d8a1b077682adb9e49e46f3921cea6e8a5024158ffdc19a26118b281d660e4febc7b18fe532555e8911c86efd19bb8b3a04c76a4d473e05472f81f0ba8d2d9ea056ed0dc3241898f80b76f55502d58e69f72b6ec",
        "r": "12f0c8e9ccf2b45f9d36a8904b72ee3cffea7549ec69accaf48cec8e93e707d0aa10939423d5c25360b7109470da70a56d8a1b077682adb9e49e46f3921cea6e8a5",
        "s": "58ffdc19a26118b281d660e4febc7b18fe532555e8911c86efd19bb8b3a04c76a4d473e05472f81f0ba8d2d9ea056ed0dc3241898f80b76f55502d58e69f72b6ec",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "30818802420160915f28c82a16592b79bbbeb35de4071a6af0d5db899a6a8626e0e5fac8266a292b7bd165b26e8196aff7de4bde17851839e3a0780098eb6e71190afcc161432c024201e1e04cf6704ec8bf5a1eef99fe1fd37198a62e9c4d4564163cf44f14161afe02f725aba7913f4b3cedba2df8a03d032db1c71a25a99e7ffd69d7080da620354982",
        "r": "160915f28c82a16592b79bbbeb35de4071a6af0d5db899a6a8626e0e5fac8266a292b7bd165b26e8196aff7de4bde17851839e3a0780098eb6e71190afcc161432c",
        "s": "1e1e04cf6704ec8bf5a1eef99fe1fd37198a62e9c4d4564163cf44f14161afe02f725aba7913f4b3cedba2df8a03d032db1c71a25a99e7ffd69d7080da620354982",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "308187024200b8643e9e469d724041a330ec46a708d432ff97cef35f82b8d1d03aae020a13c848f63b8e6f36debb0efa8d6c819c7cdcce897fe202579d8adb1f9fbacc85dc40b602414882cf595c7be047cf2771ba146ae313e91ae647d46c39a6d3a3f96b0c3479d9dbb124617c36e8565c3e31f533c42416b2115274a5ce36c5eb9609abb6c6ba421c",
        "r": "b8643e9e469d724041a330ec46a708d432ff97cef35f82b8d1d03aae020a13c848f63b8e6f36debb0efa8d6c819c7cdcce897fe202579d8adb1f9fbacc85dc40b6",
        "s": "4882cf595c7be047cf2771ba146ae313e91ae647d46c39a6d3a3f96b0c3479d9dbb124617c36e8565c3e31f533c42416b2115274a5ce36c5eb9609abb6c6ba421c",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": false
      }
    ]
  },
  "secp256k1": {
    "bits": 256,
    "coordBytes": 32,
    "order": "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    "signer": {
      "scalar": "526af0521ac6c17e3a32caa58b72fadaba469898f9fd7c17543863551fe965d4",
      "point": "046937ff9eb190cd3b53f2cc3757b7124d190af28b831aa7fc3f6f4fd2a5e1cb71d7f1d67a8e4f309e566773fce4bdb3e9604db28ef96017a11fcf811cafbc6b45",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEaTf/nrGQzTtT8sw3V7cSTRkK8ouDGqf8\nP29P0qXhy3HX8dZ6jk8wnlZnc/zkvbPpYE2yjvlgF6Efz4Ecr7xrRQ==\n-----END PUBLIC KEY-----\n",
      "privateKeyPem": "-----BEGIN PRIVATE KEY-----\nMIGEAgEAMBAGByqGSM49AgEGBSuBBAAKBG0wawIBAQQgUmrwUhrGwX46Msqli3L6\n2rpGmJj5/XwXVDhjVR/pZdShRANCAARpN/+esZDNO1PyzDdXtxJNGQryi4Map/w/\nb0/SpeHLcdfx1nqOTzCeVmdz/OS9s+lgTbKO+WAXoR/PgRyvvGtF\n-----END PRIVATE KEY-----\n"
    },
    "stranger": {
      "scalar": "804cefb7179269e08c4d3e313963c7c92e35c37496fad4d56830dcff3bc836d9",
      "point": "0428439a26c9179c0361ddaed49a1f029e136a0e06906a5999bb056d0f4da5a751dc644ad1b97b749c5d6bf7302be5643bb01ef43b48d65d44694d50a4f71492bd",
      "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEKEOaJskXnANh3a7Umh8CnhNqDgaQalmZ\nuwVtD02lp1HcZErRuXt0nF1r9zAr5WQ7sB70O0jWXURpTVCk9xSSvQ==\n-----END PUBLIC KEY-----\n"
    },
    "vectors": [
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "304502204d2d09250202f008f3a8739188c5382daa664604c1106b690fc0547e715e2c8b022100ead47afdb3f4de1364ecc3fe228226ac3cbd1231e4e2b017cf22dd6fcffc0ac8",
        "r": "4d2d09250202f008f3a8739188c5382daa664604c1106b690fc0547e715e2c8b",
        "s": "ead47afdb3f4de1364ecc3fe228226ac3cbd1231e4e2b017cf22dd6fcffc0ac8",
        "sHigh": true,
        "rHighBit": true,
        "sHighBit": true
      },
      {
        "messageHex": "696e7465726f7020766563746f7220616c706861",
        "messageUtf8": "interop vector alpha",
        "hash": "sha256",
        "der": "3044022056d0093a0609d054ef99643b9c2fff373470760247395c7c737cfac140643689022047f7914bf85ab355a37aa885ec688ec919c1b21776f259f8692cfd7286df7624",
        "r": "56d0093a0609d054ef99643b9c2fff373470760247395c7c737cfac140643689",
        "s": "47f7914bf85ab355a37aa885ec688ec919c1b21776f259f8692cfd7286df7624",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "30440220780fe22a6a4b613f36b13852d1901ba213b95222d9ee4941581931ceb104cd810220474515dc8a6d860d88656c08c8496111007216dfcdec4ba85baccd754561117d",
        "r": "780fe22a6a4b613f36b13852d1901ba213b95222d9ee4941581931ceb104cd81",
        "s": "474515dc8a6d860d88656c08c8496111007216dfcdec4ba85baccd754561117d",
        "sHigh": false,
        "rHighBit": true,
        "sHighBit": false
      },
      {
        "messageHex": "696e7465726f7020766563746f722062657461",
        "messageUtf8": "interop vector beta",
        "hash": "sha256",
        "der": "3046022100ae57a2eb2b18c53d93e5c84f3fe51b18271855c8c387c0ea7cd01f9fd45f4937022100dc2f59ba1b88deab533b1e970325720b9a3d6a8449001d89d4fefbd7682209b3",
        "r": "ae57a2eb2b18c53d93e5c84f3fe51b18271855c8c387c0ea7cd01f9fd45f4937",
        "s": "dc2f59ba1b88deab533b1e970325720b9a3d6a8449001d89d4fefbd7682209b3",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "3045022100a1e4bf32a6c7edd1c659da14b95133a7d18c1432485dcc4449b263adc0b6131302202f613a016e1c5f71491a22e565dcbab457265092abdba055cb308782d4de8794",
        "r": "a1e4bf32a6c7edd1c659da14b95133a7d18c1432485dcc4449b263adc0b61313",
        "s": "2f613a016e1c5f71491a22e565dcbab457265092abdba055cb308782d4de8794",
        "sHigh": false,
        "rHighBit": false,
        "sHighBit": true
      },
      {
        "messageHex": "756e61757468656e74696361746564207061796c6f6164",
        "messageUtf8": "unauthenticated payload",
        "hash": "sha256",
        "der": "304602210093e73e8b6b0b1a491f0fd0bb4477446434b7628a9c083faceed8e4802e23de32022100cfe0246acef84a0289cad00ea9450f03c90ea69391eaffb21199bb0b01ccf6b1",
        "r": "93e73e8b6b0b1a491f0fd0bb4477446434b7628a9c083faceed8e4802e23de32",
        "s": "cfe0246acef84a0289cad00ea9450f03c90ea69391eaffb21199bb0b01ccf6b1",
        "sHigh": true,
        "rHighBit": false,
        "sHighBit": true
      }
    ]
  }
};
