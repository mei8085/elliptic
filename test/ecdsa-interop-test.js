/* eslint-env node, mocha */
'use strict';

var assert = require('assert');
var crypto = require('crypto');
var BN = require('bn.js');

var elliptic = require('../');
var Signature = require('../lib/elliptic/ec/signature');
var vectors = require('./fixtures/ecdsa-interop-vectors');

// Integration coverage for the ECDSA signature wire format.
//
// Two properties are checked independently of one another:
//
//   * encoding faithfulness - a signature this library exports must carry
//     exactly the same r/s values, and re-export must round-trip bit for
//     bit against a signature produced by a different implementation;
//   * message authentication - a structurally valid signature is only
//     accepted when it actually authenticates the message and key under
//     test, never merely because its bytes are well formed.
//
// The independent implementation used for cross-checks is the platform
// `crypto` module (OpenSSL). The fixtures are static and were generated
// offline, so a test run never asks this library to validate its own
// output through its own reader. When the host has no usable Node crypto
// (for example the browser test bundle), the suite is skipped rather than
// silently downgraded to self-checking.

var hasNodeCrypto = typeof crypto.sign === 'function' &&
  typeof crypto.verify === 'function' &&
  typeof crypto.createPublicKey === 'function' &&
  typeof crypto.createPrivateKey === 'function' &&
  typeof crypto.createHash === 'function';

var CURVES = [ 'p192', 'p224', 'p256', 'p384', 'p521', 'secp256k1' ];

// DER tag constants, spelled out rather than pulled from the library so a
// change in the library's encoder cannot move the expectation.
var SEQUENCE = 0x30;
var INTEGER = 0x02;

function toBN(hex) {
  return new BN(hex, 16);
}

function hexToArray(hex) {
  if (hex.length % 2 !== 0)
    hex = '0' + hex;
  var out = [];
  for (var i = 0; i < hex.length; i += 2)
    out.push(parseInt(hex.substr(i, 2), 16));
  return out;
}

function arrayToHex(arr) {
  var out = '';
  for (var i = 0; i < arr.length; i++)
    out += (arr[i] < 0x10 ? '0' : '') + arr[i].toString(16);
  return out;
}

function padHex(hex, bytes) {
  while (hex.length < bytes * 2)
    hex = '0' + hex;
  return hex;
}

// Minimal, strict DER reader for `SEQUENCE { INTEGER r, INTEGER s }`.
// It enforces the DER rules a conforming peer is entitled to rely on:
// minimal length encoding, no indefinite lengths, positive integers,
// no redundant leading zero octets and no trailing bytes. Returns r and
// s as lowercase hex strings without leading zeroes.
function parseStrictDer(input) {
  var buf = typeof input === 'string' ? hexToArray(input) :
    Array.prototype.slice.call(input);
  var pos = 0;

  function readLength() {
    assert.ok(pos < buf.length, 'DER: truncated length');
    var first = buf[pos++];
    if ((first & 0x80) === 0)
      return first;
    var count = first & 0x7f;
    assert.notEqual(count, 0, 'DER: indefinite length is not allowed');
    assert.ok(count <= 2, 'DER: length encoded in too many octets');
    assert.ok(buf[pos] !== 0, 'DER: length has a leading zero octet');
    var value = 0;
    for (var i = 0; i < count; i++) {
      assert.ok(pos < buf.length, 'DER: truncated length');
      value = value * 256 + buf[pos++];
    }
    assert.ok(value >= 0x80, 'DER: length is not minimally encoded');
    return value;
  }

  function readInteger() {
    assert.ok(pos < buf.length, 'DER: truncated integer tag');
    assert.equal(buf[pos++], INTEGER, 'DER: expected INTEGER tag');
    var len = readLength();
    assert.ok(len > 0, 'DER: empty INTEGER');
    assert.ok(pos + len <= buf.length, 'DER: integer runs past buffer');
    var bytes = buf.slice(pos, pos + len);
    pos += len;
    assert.equal(bytes[0] & 0x80, 0, 'DER: INTEGER must be non-negative');
    if (bytes.length > 1) {
      assert.ok(!(bytes[0] === 0 && (bytes[1] & 0x80) === 0),
        'DER: INTEGER has a redundant leading zero');
    }
    return arrayToHex(bytes).replace(/^0+(?=.)/, '');
  }

  assert.ok(buf.length > 0, 'DER: empty input');
  assert.equal(buf[pos++], SEQUENCE, 'DER: expected SEQUENCE tag');
  var bodyLen = readLength();
  assert.ok(pos + bodyLen <= buf.length, 'DER: sequence runs past buffer');
  var end = pos + bodyLen;
  var r = readInteger();
  var s = readInteger();
  assert.equal(pos, end, 'DER: trailing bytes inside sequence');
  assert.equal(pos, buf.length, 'DER: trailing bytes after sequence');
  return { r: r, s: s };
}

// Independent minimal encoder for the same structure. Used to state what
// the canonical bytes for given r/s integers must be.
function encodeStrictDer(rHex, sHex) {
  function length(len) {
    if (len < 0x80)
      return [ len ];
    var octets = [];
    var value = len;
    while (value > 0) {
      octets.unshift(value & 0xff);
      value = value >>> 8;
    }
    return [ 0x80 | octets.length ].concat(octets);
  }
  function integer(hex) {
    var bytes = hexToArray(hex.replace(/^0+/, '') || '0');
    if (bytes[0] & 0x80)
      bytes = [ 0 ].concat(bytes);
    return [ INTEGER ].concat(length(bytes.length), bytes);
  }
  var body = integer(rHex).concat(integer(sHex));
  return arrayToHex([ SEQUENCE ].concat(length(body.length), body));
}

function hashMessage(hashName, messageHex) {
  return crypto.createHash(hashName)
    .update(Buffer.from(messageHex, 'hex'))
    .digest();
}

// The integer e that ECDSA feeds into its verifier: the leftmost
// `bits` bits of the digest.
function digestToScalar(digest, bits) {
  var bytes = Math.ceil(bits / 8);
  return new BN(digest.slice(0, Math.min(digest.length, bytes)));
}

function describeSuite() {
  return hasNodeCrypto ? describe : describe.skip;
}

describeSuite()('ECDSA interoperability', function() {
  this.timeout(60000);

  CURVES.forEach(function(name) {
    describe('curve ' + name, function() {
      var fixture = vectors[name];
      var ec;
      var signer;
      var stranger;
      var n;
      var nh;
      var coordBytes;

      before(function() {
        assert(fixture, 'missing fixture for ' + name);

        var pub = null;
        try {
          pub = crypto.createPublicKey(fixture.signer.publicKeyPem);
        } catch (err) {
          pub = null;
        }
        if (!pub) {
          // The host's crypto stack does not know this curve; there is no
          // independent implementation to compare against here.
          this.skip();
        }

        ec = new elliptic.ec(name);
        n = toBN(fixture.order);
        nh = n.ushrn(1);
        coordBytes = Math.ceil(fixture.bits / 8);

        signer = ec.keyFromPrivate(fixture.signer.scalar, 'hex');
        stranger = ec.keyFromPrivate(fixture.stranger.scalar, 'hex');

        // The fixture key pair is internally consistent: the recorded
        // private scalar must produce the recorded public point.
        assert.equal(signer.getPublic('hex'), fixture.signer.point,
          'fixture key pair does not match the recorded point');
        // Re-importing the recorded point yields the same key.
        assert.equal(
          ec.keyFromPublic(fixture.signer.point, 'hex')
            .getPublic().eq(signer.getPublic()),
          true,
          'recorded point does not re-import to the same key');
      });

      describe('signature encoding produced elsewhere', function() {
        fixture.vectors.forEach(function(vector) {
          it('decodes r/s and re-exports identical bytes (' +
              vector.messageUtf8 + ', s' +
              (vector.sHigh ? ' > n/2' : ' <= n/2') + ')', function() {
            var decoded = parseStrictDer(vector.der);
            assert.equal(decoded.r, vector.r, 'DER r does not match fixture');
            assert.equal(decoded.s, vector.s, 'DER s does not match fixture');

            // The recorded signature is already in canonical DER form; the
            // independent encoder agrees byte for byte.
            assert.equal(encodeStrictDer(vector.r, vector.s), vector.der,
              'fixture signature is not canonical DER');

            // Reading and re-exporting preserves the exact integer values
            // and the exact octet encoding.
            var signature = new Signature(vector.der, 'hex');
            assert.equal(signature.r.toString(16),
              toBN(vector.r).toString(16));
            assert.equal(signature.s.toString(16),
              toBN(vector.s).toString(16));
            assert.equal(signature.toDER('hex'), vector.der,
              're-export changed the encoded signature');
            assert.equal(arrayToHex(signature.toDER()), vector.der,
              'byte-array export changed the encoded signature');
          });

          it('keeps signer identity and value range (' +
              vector.messageUtf8 + ')', function() {
            var r = toBN(vector.r);
            var s = toBN(vector.s);

            // r and s are the values carried by the encoding, and both sit
            // in the range a conforming verifier must enforce.
            assert.equal(r.cmpn(0) > 0 && r.cmp(n) < 0, true,
              'r out of range');
            assert.equal(s.cmpn(0) > 0 && s.cmp(n) < 0, true,
              's out of range');

            // The recorded curve size bounds the encoded scalar widths.
            assert.ok(r.bitLength() <= fixture.bits, 'r exceeds curve');
            assert.ok(s.bitLength() <= fixture.bits, 's exceeds curve');

            // The signature authenticates exactly the recorded signer, for
            // exactly the recorded message.
            var digest = hashMessage(vector.hash, vector.messageHex);
            assert.equal(signer.verify(digest, vector.der), true,
              'signer does not verify its own recorded signature');
            assert.equal(stranger.verify(digest, vector.der), false,
              'unrelated key accepted the signature');
          });
        });

        it('round-trips every recorded signature through DER without loss',
          function() {
            fixture.vectors.forEach(function(vector) {
              var signature = new Signature(vector.der, 'hex');
              assert.equal(signature.toDER('hex'), vector.der);
              assert.equal(signature.r.toString(16),
                toBN(vector.r).toString(16));
              assert.equal(signature.s.toString(16),
                toBN(vector.s).toString(16));
            });
          });
      });

      describe('independent verifier reading this library', function() {
        fixture.vectors.forEach(function(vector) {
          it('accepts re-encoded recorded signatures (' +
              vector.messageUtf8 + ')', function() {
            var reencoded = new Signature(vector.der, 'hex').toDER('hex');
            var ok = crypto.verify(vector.hash,
              Buffer.from(vector.messageHex, 'hex'),
              {
                key: crypto.createPublicKey(fixture.signer.publicKeyPem),
                dsaEncoding: 'der',
              },
              Buffer.from(reencoded, 'hex'));
            assert.equal(ok, true,
              'independent verifier rejected the re-encoded signature');
          });
        });

        it('accepts a freshly exported signature from this library',
          function() {
            var message = Buffer.from('fresh export on ' + name);
            var digest = crypto.createHash('sha256').update(message).digest();

            var signature = signer.sign(digest);
            var der = signature.toDER('hex');

            // Bytes this library emitted are valid DER by the strict reader
            // used above and decode back to the signed values.
            var decoded = parseStrictDer(der);
            assert.equal(decoded.r, signature.r.toString(16));
            assert.equal(decoded.s, signature.s.toString(16));

            // And an independent verifier can interpret them for the right
            // message and key.
            assert.equal(
              crypto.verify('sha256', message, {
                key: crypto.createPublicKey(fixture.signer.publicKeyPem),
                dsaEncoding: 'der',
              }, Buffer.from(der, 'hex')),
              true,
              'independent verifier rejected this library\'s signature');

            // The same signature must not authenticate a different message.
            var other = Buffer.from('fresh export on ' + name + ' (other)');
            assert.equal(
              crypto.verify('sha256', other, {
                key: crypto.createPublicKey(fixture.signer.publicKeyPem),
                dsaEncoding: 'der',
              }, Buffer.from(der, 'hex')),
              false,
              'independent verifier accepted the wrong message');
          });

        it('interprets a signature freshly produced by the other side',
          function() {
            var message = Buffer.from('fresh import on ' + name);
            var digest = crypto.createHash('sha256').update(message).digest();

            var der = crypto.sign('sha256', message, {
              key: crypto.createPrivateKey(fixture.signer.privateKeyPem),
              dsaEncoding: 'der',
            });

            // The independent implementation's output is valid DER under
            // the strict reader, and decodes to the same r/s the library
            // will use.
            var decoded = parseStrictDer(der);
            var signature = new Signature(der, 'hex');
            assert.equal(signature.r.toString(16), decoded.r);
            assert.equal(signature.s.toString(16), decoded.s);

            assert.equal(signer.verify(digest, der), true,
              'library rejected a valid signature from the other side');
            assert.equal(stranger.verify(digest, der), false,
              'library accepted the other side\'s signature under a' +
              ' different key');
          });

        it('produces a signature the other side verifies after being read' +
            ' and re-exported', function() {
          var message = Buffer.from('re-export on ' + name);
          var digest = crypto.createHash('sha256').update(message).digest();

          var created = signer.sign(digest);
          var reencoded = new Signature(created.toDER('hex'), 'hex')
            .toDER('hex');

          assert.equal(
            crypto.verify('sha256', message, {
              key: crypto.createPublicKey(fixture.signer.publicKeyPem),
              dsaEncoding: 'der',
            }, Buffer.from(reencoded, 'hex')),
            true);
        });
      });

      describe('encoding does not imply authentication', function() {
        var vector;

        before(function() {
          vector = fixture.vectors.filter(function(item) {
            return !item.sHigh;
          })[0];
          assert(vector, 'expected a low-s fixture vector');
        });

        it('rejects a well-formed signature over a different message',
          function() {
            // Same key, same encoding rules, different payload: the bytes
            // still parse but must not authenticate.
            var other = fixture.vectors.filter(function(item) {
              return item.messageUtf8 !== vector.messageUtf8;
            })[0];
            assert.notEqual(other, undefined);

            var decoded = parseStrictDer(vector.der);
            assert.equal(encodeStrictDer(decoded.r, decoded.s), vector.der);

            var wrongDigest = hashMessage(other.hash, other.messageHex);
            assert.equal(signer.verify(wrongDigest, vector.der), false,
              'library accepted a signature for the wrong message');
            assert.equal(
              crypto.verify(vector.hash,
                Buffer.from(other.messageHex, 'hex'), {
                  key: crypto.createPublicKey(fixture.signer.publicKeyPem),
                  dsaEncoding: 'der',
                },
                Buffer.from(vector.der, 'hex')),
              false,
              'independent verifier accepted the wrong message');
          });

        it('rejects a well-formed signature under a different key',
          function() {
            var digest = hashMessage(vector.hash, vector.messageHex);
            assert.equal(signer.verify(digest, vector.der), true);

            assert.equal(stranger.verify(digest, vector.der), false,
              'library accepted the signature under an unrelated key');
            assert.equal(
              crypto.verify(vector.hash,
                Buffer.from(vector.messageHex, 'hex'), {
                  key: crypto.createPublicKey(fixture.stranger.publicKeyPem),
                  dsaEncoding: 'der',
                },
                Buffer.from(vector.der, 'hex')),
              false,
              'independent verifier accepted the signature under a' +
              ' different key');
          });

        it('rejects a DER-valid but numerically altered signature',
          function() {
            // Change s by one, keeping r untouched. The result is still
            // canonical DER of in-range values but no longer authenticates.
            var r = toBN(vector.r);
            var s = toBN(vector.s);
            var alteredS = s.addn(1);
            if (alteredS.cmp(n) >= 0)
              alteredS = s.subn(1);
            assert.equal(alteredS.eq(s), false);
            assert.equal(alteredS.cmpn(0) > 0 && alteredS.cmp(n) < 0, true);

            var altered = encodeStrictDer(r.toString(16),
              alteredS.toString(16));

            // The altered bytes really are canonical DER with the stated
            // values, so rejection cannot be blamed on a parse failure.
            var decoded = parseStrictDer(altered);
            assert.equal(decoded.r, vector.r);
            assert.equal(decoded.s, alteredS.toString(16));

            var digest = hashMessage(vector.hash, vector.messageHex);
            assert.equal(signer.verify(digest, altered), false,
              'library accepted an altered signature');

            assert.equal(
              crypto.verify(vector.hash,
                Buffer.from(vector.messageHex, 'hex'), {
                  key: crypto.createPublicKey(fixture.signer.publicKeyPem),
                  dsaEncoding: 'der',
                },
                Buffer.from(altered, 'hex')),
              false,
              'independent verifier accepted an altered signature');
          });

        it('does not conflate encoding acceptance with verification',
          function() {
            var digest = hashMessage(vector.hash, vector.messageHex);
            var signature = new Signature(vector.der, 'hex');

            // Constructing a signature from DER succeeds regardless of the
            // message; only verification binds it to a payload.
            assert.equal(signature.toDER('hex'), vector.der);

            var other = fixture.vectors.filter(function(item) {
              return item.messageUtf8 !== vector.messageUtf8;
            })[0];
            var otherDigest = hashMessage(other.hash, other.messageHex);

            assert.equal(signer.verify(digest, signature), true);
            assert.equal(signer.verify(otherDigest, signature), false);
          });
      });

      describe('signing policy is preserved, not tightened', function() {
        it('accepts both s halves of one signature', function() {
          var low = fixture.vectors.filter(function(item) {
            return !item.sHigh;
          })[0];
          assert(low, 'expected a low-s fixture vector');

          var sLow = toBN(low.s);
          var sHigh = n.sub(sLow);

          // The complement of a valid s is itself a valid s for the same r
          // and message; s_low + s_high === n and the halves sit on opposite
          // sides of n/2.
          assert.equal(sLow.add(sHigh).eq(n), true);
          assert.equal(sHigh.cmp(nh) > 0, true);
          assert.equal(sLow.cmp(nh) <= 0, true);

          var digest = hashMessage(low.hash, low.messageHex);
          assert.equal(signer.verify(digest, low.der), true);
          assert.equal(signer.verify(digest,
            encodeStrictDer(low.r, sHigh.toString(16))), true);

          // The other implementation agrees both halves authenticate the
          // message, so accepting high s is not a deviation introduced here.
          assert.equal(
            crypto.verify(low.hash, Buffer.from(low.messageHex, 'hex'), {
              key: crypto.createPublicKey(fixture.signer.publicKeyPem),
              dsaEncoding: 'der',
            }, Buffer.from(encodeStrictDer(low.r, sHigh.toString(16)), 'hex')),
            true,
            'independent verifier rejected the high-s encoding');
        });

        it('does not canonicalize a signature that came in as high s',
          function() {
            var high = fixture.vectors.filter(function(item) {
              return item.sHigh;
            })[0];
            assert(high);

            // Reading and re-exporting must preserve the high-s value rather
            // than silently rewriting it to the low half.
            var signature = new Signature(high.der, 'hex');
            assert.equal(signature.toDER('hex'), high.der);
            assert.equal(signature.s.toString(16),
              toBN(high.s).toString(16));
            assert.equal(toBN(high.s).cmp(nh) > 0, true,
              'expected the fixture s to be in the upper half');
          });

        it('leaves the default signing path free to emit either s half',
          function() {
            // Several default signatures must not all land in the low half;
            // otherwise the `canonical` option would effectively be applied
            // by default, tightening existing behaviour.
            var seenHigh = 0;
            var rounds = 32;
            for (var i = 0; i < rounds; i++) {
              var message = Buffer.from('default policy ' + name + ' ' + i);
              var digest = crypto.createHash('sha256').update(message).digest();
              var signature = signer.sign(digest);
              var der = signature.toDER('hex');

              var decoded = parseStrictDer(der);
              var s = toBN(decoded.s);
              assert.equal(s.cmpn(0) > 0 && s.cmp(n) < 0, true,
                'default signature s out of range');
              if (s.cmp(nh) > 0)
                seenHigh++;

              // Either half must still be a valid signature the other
              // implementation accepts; policy affects encoding, not
              // validity.
              assert.equal(
                crypto.verify('sha256', message, {
                  key: crypto.createPublicKey(fixture.signer.publicKeyPem),
                  dsaEncoding: 'der',
                }, Buffer.from(der, 'hex')),
                true);
            }
            assert.ok(seenHigh > 0,
              'default signing never produced the high s half; the' +
              ' library appears to force low s');
          });

        it('honours an explicit canonical request without breaking' +
            ' interoperability', function() {
          var message = Buffer.from('canonical request ' + name);
          var digest = crypto.createHash('sha256').update(message).digest();

          var signature = signer.sign(digest, { canonical: true });
          var der = signature.toDER('hex');

          var decoded = parseStrictDer(der);
          var s = toBN(decoded.s);
          assert.equal(s.cmp(nh) <= 0, true,
            'canonical signature s is not in the lower half');

          assert.equal(
            crypto.verify('sha256', message, {
              key: crypto.createPublicKey(fixture.signer.publicKeyPem),
              dsaEncoding: 'der',
            }, Buffer.from(der, 'hex')),
            true,
            'independent verifier rejected a canonical signature');

          // Flipping to the complementary s yields the other valid encoding
          // of the same signature, which must also verify.
          var flipped = encodeStrictDer(signature.r.toString(16),
            n.sub(s).toString(16));
          assert.equal(signer.verify(digest, flipped), true);
          assert.equal(
            crypto.verify('sha256', message, {
              key: crypto.createPublicKey(fixture.signer.publicKeyPem),
              dsaEncoding: 'der',
            }, Buffer.from(flipped, 'hex')),
            true);
        });

        it('encodes scalars at the curve\'s native width', function() {
          var message = Buffer.from('width check ' + name);
          var digest = crypto.createHash('sha256').update(message).digest();
          var signature = signer.sign(digest);

          var decoded = parseStrictDer(signature.toDER('hex'));
          // Allowing for the one sign octet, each integer occupies at most
          // one coordinate width and never more.
          assert.ok(hexToArray(decoded.r).length <= coordBytes + 1);
          assert.ok(hexToArray(decoded.s).length <= coordBytes + 1);

          // The fixed-width fixture scalar and point keep the key on the
          // curve size the fixture records.
          assert.equal(fixture.signer.scalar.length, coordBytes * 2);
          assert.equal(fixture.signer.point.length,
            (1 + 2 * coordBytes) * 2);
          assert.equal(padHex(fixture.signer.scalar, coordBytes),
            fixture.signer.scalar);
        });
      });

      describe('signature input representations', function() {
        var vector;

        before(function() {
          vector = fixture.vectors.filter(function(item) {
            return item.rHighBit || item.sHighBit;
          })[0];
          vector = vector || fixture.vectors[0];
        });

        it('treats hex, byte array and r/s object forms alike',
          function() {
            var digest = hashMessage(vector.hash, vector.messageHex);

            var fromHex = signer.verify(digest, vector.der);
            var fromArray = signer.verify(digest, hexToArray(vector.der));
            var fromBuffer = signer.verify(digest,
              Buffer.from(vector.der, 'hex'));
            var fromObject = signer.verify(digest, {
              r: vector.r,
              s: vector.s,
            });

            assert.equal(fromHex, true);
            assert.equal(fromArray, true);
            assert.equal(fromBuffer, true);
            assert.equal(fromObject, true);
          });

        it('recovers the recorded signer from each input form',
          function() {
            var digest = hashMessage(vector.hash, vector.messageHex);
            var e = digestToScalar(digest, n.bitLength());
            var expected = signer.getPublic();

            [ vector.der, hexToArray(vector.der),
              Buffer.from(vector.der, 'hex'), { r: vector.r, s: vector.s },
            ].forEach(function(input) {
              var signature = new Signature(input, 'hex');
              var recovered = false;
              for (var i = 0; i < 4; i++) {
                var candidate;
                try {
                  candidate = ec.recoverPubKey(e, signature, i);
                } catch (err) {
                  continue;
                }
                if (candidate.eq(expected)) {
                  recovered = true;
                  break;
                }
              }
              assert.equal(recovered, true,
                'could not recover the recorded signer from an input form');
            });
          });
      });

      describe('values independent of the encoding', function() {
        it('keeps the exported r/s equal to the signed values', function() {
          var message = Buffer.from('value stability ' + name);
          var digest = crypto.createHash('sha256').update(message).digest();
          var signature = signer.sign(digest);

          var der = signature.toDER('hex');
          var decoded = parseStrictDer(der);

          assert.equal(decoded.r, signature.r.toString(16));
          assert.equal(decoded.s, signature.s.toString(16));

          // Reading the exported bytes back must not change the integers,
          // and an independent decode of the same bytes agrees.
          var reread = new Signature(der, 'hex');
          assert.equal(reread.r.toString(16), signature.r.toString(16));
          assert.equal(reread.s.toString(16), signature.s.toString(16));
          assert.equal(reread.r.toString(16), decoded.r);
          assert.equal(reread.s.toString(16), decoded.s);
          assert.equal(toBN(decoded.r).cmpn(0) > 0 &&
            toBN(decoded.r).cmp(n) < 0, true);
          assert.equal(toBN(decoded.s).cmpn(0) > 0 &&
            toBN(decoded.s).cmp(n) < 0, true);
        });
      });
    });
  });
});
