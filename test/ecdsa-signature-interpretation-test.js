/* eslint-env node, mocha */
'use strict';

// Integration coverage for how a single signature input is interpreted by
// the public entry points that accept it:
//
//   * `new Signature(input, enc)`           - parsing
//   * `EC#verify(msg, signature, key)`      - authentication
//   * `EC#recoverPubKey(msg, sig, j, enc)`  - signer recovery
//   * `EC#getKeyRecoveryParam(msg, sig, Q)` - recovery parameter
//
// The same input must mean exactly one thing at all of them:
//
//   * a canonical, strict-DER byte sequence is one signature, and the
//     integers it decodes to are the ones every entry acts on;
//   * an explicit `{ r, s }` component object is one signature too, and is
//     not re-read as DER merely because its text happens to look like it;
//   * when a byte container also carries unrelated r/s properties, the DER
//     bytes are authoritative while they parse, so no entry may act on the
//     component reading instead;
//   * a byte sequence that is not strict DER is rejected by every entry;
//     if such an input also carries components, all entries still resolve
//     it the same way and it never stands for another key's signature;
//   * signature views that share the very same `r`/`s` storage still keep
//     their own scope (declared recovery parameter vs. brute force), and no
//     entry rewrites caller-owned bytes, component objects or instances;
//   * the authenticated key and the recovered point always belong to the
//     input being examined, never to a previous call.
//
// The DER helpers below are written independently of the library's own
// encoder/parser, so the expectations do not move when the library does.
// Only public API is exercised; no library file is modified.

var assert = require('assert');
var BN = require('bn.js');

var elliptic = require('../');
var Signature = require('../lib/elliptic/ec/signature');

var SEQUENCE = 0x30;
var INTEGER = 0x02;

// Prime-order short Weierstrass curves that back ECDSA in this library.
var CURVES = [
  { name: 'p192', keyBytes: 24 },
  { name: 'p224', keyBytes: 28 },
  { name: 'p256', keyBytes: 32 },
  { name: 'p384', keyBytes: 48 },
  { name: 'p521', keyBytes: 66 },
  { name: 'secp256k1', keyBytes: 32 },
];

var MESSAGE = [ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 ];
var OTHER_MESSAGE = [ 0xde, 0xad, 0xbe, 0xef ];

var HAS_BUFFER = typeof Buffer !== 'undefined' &&
  typeof Buffer.from === 'function';

// A fixed nonzero private scalar well below the order of every curve that
// is wide enough for the given number of bytes.
function privateScalar(keyBytes, byte) {
  var out = '';
  for (var i = 0; i < keyBytes; i++)
    out += byte;
  return out;
}

function toHex(bytes) {
  var out = '';
  for (var i = 0; i < bytes.length; i++) {
    var byte = bytes[i] & 0xff;
    out += (byte < 0x10 ? '0' : '') + byte.toString(16);
  }
  return out;
}

function toUint8(bytes) {
  var out = new Uint8Array(bytes.length);
  for (var i = 0; i < bytes.length; i++)
    out[i] = bytes[i];
  return out;
}

function toArrayLike(bytes) {
  var out = { length: bytes.length };
  for (var i = 0; i < bytes.length; i++)
    out[i] = bytes[i];
  return out;
}

// Strict DER building blocks, independent of the library.
function encodeLength(len) {
  if (len < 0x80)
    return [ len ];
  var octets = [];
  var value = len;
  while (value > 0) {
    octets.unshift(value & 0xff);
    value = Math.floor(value / 256);
  }
  return [ 0x80 | octets.length ].concat(octets);
}

function magnitude(bn) {
  var bytes = bn.toArray();
  while (bytes.length > 1 && bytes[0] === 0)
    bytes = bytes.slice(1);
  return bytes;
}

// DER INTEGER content octets for a non-negative value: minimal, and with a
// single leading zero only when it is needed to keep the sign bit clear.
function positiveOctets(bn) {
  var bytes = magnitude(bn);
  if (bytes[0] & 0x80)
    bytes = [ 0 ].concat(bytes);
  return bytes;
}

function derInteger(octets) {
  return [ INTEGER ].concat(encodeLength(octets.length), octets);
}

function derSequence(body) {
  return [ SEQUENCE ].concat(encodeLength(body.length), body);
}

function encodeDer(r, s) {
  return derSequence(derInteger(positiveOctets(r))
    .concat(derInteger(positiveOctets(s))));
}

// Collect the non-canonical / structurally broken encodings that strict DER
// forbids. Every one of them must be rejected, not merely fail to verify.
function malformedEncodings(r, s) {
  var rOctets = positiveOctets(r);
  var sOctets = positiveOctets(s);
  var body = derInteger(rOctets).concat(derInteger(sOctets));
  var canonical = derSequence(body);

  var vectors = [
    { name: 'wrong outer tag',
      bytes: [ 0x31 ].concat(encodeLength(body.length), body) },
    { name: 'trailing byte after the sequence',
      bytes: canonical.concat([ 0x00 ]) },
    { name: 'truncated sequence',
      bytes: canonical.slice(0, -1) },
    { name: 'indefinite length',
      bytes: [ 0x30, 0x80 ].concat(body, [ 0x00, 0x00 ]) },
    { name: 'non-minimal length octets',
      bytes: body.length < 0x80 ?
        [ 0x30, 0x81, body.length ].concat(body) :
        [ 0x30, 0x82, 0x00, body.length ].concat(body) },
    { name: 'leading zero in the length',
      bytes: [ 0x30, 0x82, 0x00, body.length ].concat(body) },
    { name: 'wrong inner tag',
      bytes: [ 0x30 ].concat(encodeLength(body.length), [ 0x03 ],
        body.slice(1)) },
    { name: 'non-minimal r',
      bytes: derSequence(derInteger([ 0x00 ].concat(rOctets))
        .concat(derInteger(sOctets))) },
    { name: 'non-minimal s',
      bytes: derSequence(derInteger(rOctets)
        .concat(derInteger([ 0x00 ].concat(sOctets)))) },
    { name: 'negative r',
      bytes: derSequence([ 0x02, 0x01, 0x80 ].concat(derInteger(sOctets))) },
    { name: 'negative s',
      bytes: derSequence(derInteger(rOctets).concat([ 0x02, 0x01, 0x80 ])) },
    { name: 'sequence length too long',
      bytes: [ 0x30 ].concat(encodeLength(body.length + 1), body) },
    { name: 'sequence length too short',
      bytes: [ 0x30 ].concat(encodeLength(body.length - 1), body) },
    { name: 'extra octet inside the sequence',
      bytes: derSequence(body.concat([ 0x00 ])) },
    { name: 'empty input',
      bytes: [] },
    { name: 'sequence tag only',
      bytes: [ SEQUENCE ] },
  ];

  return vectors;
}

function assertRejected(description, fn) {
  var threw = false;
  try {
    fn();
  } catch (err) {
    threw = true;
  }
  assert.ok(threw, description);
}

function recoverOrNull(ec, msg, input, recoveryParam, enc) {
  try {
    return ec.recoverPubKey(msg, input, recoveryParam, enc);
  } catch (err) {
    return null;
  }
}

function verifyOrNull(ec, msg, input, key) {
  try {
    return ec.verify(msg, input, key);
  } catch (err) {
    return null;
  }
}

describe('ECDSA signature interpretation consistency', function() {
  CURVES.forEach(function(spec) {
    describe('curve ' + spec.name, function() {
      this.timeout(30000);

      var ec;
      var n;
      var keyA;
      var keyB;
      var pubA;
      var pubB;
      var sigA;
      var sigB;
      var recA;
      var recB;
      var derA;
      var derB;
      var derAHex;

      before(function() {
        ec = new elliptic.ec(spec.name);
        n = ec.n;
        keyA = ec.keyFromPrivate(privateScalar(spec.keyBytes, '11'), 'hex');
        keyB = ec.keyFromPrivate(privateScalar(spec.keyBytes, '22'), 'hex');
        pubA = keyA.getPublic();
        pubB = keyB.getPublic();
        assert(!pubA.eq(pubB), 'test keys must be distinct');

        sigA = ec.sign(MESSAGE, keyA);
        sigB = ec.sign(OTHER_MESSAGE, keyB);
        recA = sigA.recoveryParam;
        recB = sigB.recoveryParam;
        derA = sigA.toDER();
        derB = sigB.toDER();
        derAHex = toHex(derA);
      });

      it('exports its components as canonical strict DER', function() {
        // The independent encoder and the library exporter agree byte for
        // byte, so the bytes used below are a faithful DER reading of r/s.
        assert.strictEqual(toHex(encodeDer(sigA.r, sigA.s)), toHex(derA));

        var parsed = new Signature(derA);
        assert(parsed.r.eq(sigA.r));
        assert(parsed.s.eq(sigA.s));
        // DER carries no recovery parameter, so none may be invented.
        assert.strictEqual(parsed.recoveryParam, null);
        assert.strictEqual(toHex(parsed.toDER()), toHex(derA));
      });

      it('authenticates and recovers the signer from DER bytes', function() {
        assert.strictEqual(ec.verify(MESSAGE, derA, keyA), true);
        assert.strictEqual(keyA.verify(MESSAGE, derA), true);
        assert(ec.recoverPubKey(MESSAGE, derA, recA).eq(pubA));
        assert.strictEqual(ec.getKeyRecoveryParam(MESSAGE, derA, pubA), recA);

        // The same bytes under another key, message or recovery bit must
        // never authenticate or recover this signer.
        assert.strictEqual(ec.verify(MESSAGE, derA, keyB), false);
        assert.strictEqual(ec.verify(OTHER_MESSAGE, derA, keyA), false);
        assert(!ec.recoverPubKey(MESSAGE, derA, recA ^ 1).eq(pubA));
        assertRejected('recovery parameter for a foreign public key',
          function() {
            ec.getKeyRecoveryParam(MESSAGE, derA, pubB);
          });
      });

      it('reads the same DER from every supported byte container',
        function() {
          var containers = [
            [ 'array', derA.slice() ],
            [ 'Uint8Array', toUint8(derA) ],
            [ 'array-like object', toArrayLike(derA) ],
          ];
          if (HAS_BUFFER)
            containers.push([ 'Buffer', Buffer.from(derA) ]);

          containers.forEach(function(entry) {
            var label = entry[0];
            var input = entry[1];
            assert.strictEqual(ec.verify(MESSAGE, input, keyA), true, label);
            assert(ec.recoverPubKey(MESSAGE, input, recA).eq(pubA), label);
            assert.strictEqual(
              ec.getKeyRecoveryParam(MESSAGE, input, pubA), recA, label);
            assert.strictEqual(ec.verify(MESSAGE, input, keyB), false, label);
          });
        });

      it('reads explicit components as one signature at every entry',
        function() {
          var forms = [
            [ 'hex strings', {
              r: sigA.r.toString(16),
              s: sigA.s.toString(16),
            } ],
            [ 'big numbers', {
              r: sigA.r.clone(),
              s: sigA.s.clone(),
            } ],
            [ 'byte arrays', {
              r: sigA.r.toArray(),
              s: sigA.s.toArray(),
            } ],
          ];

          forms.forEach(function(entry) {
            var label = entry[0];
            var input = entry[1];

            var parsed = new Signature(input);
            assert(parsed.r.eq(sigA.r), label);
            assert(parsed.s.eq(sigA.s), label);
            assert.strictEqual(parsed.recoveryParam, null, label);

            assert.strictEqual(ec.verify(MESSAGE, input, keyA), true, label);
            assert(ec.recoverPubKey(MESSAGE, input, recA).eq(pubA), label);
            assert.strictEqual(
              ec.getKeyRecoveryParam(MESSAGE, input, pubA), recA, label);
            assert.strictEqual(ec.verify(MESSAGE, input, keyB), false, label);
          });
        });

      it('does not re-read a component object as encoded DER text',
        function() {
          // `r` is the DER hex of a perfectly valid signature. If any entry
          // decoded it as bytes instead of using it as an integer, that
          // entry would see a different signature than the parser does.
          var input = { r: derAHex, s: '01' };

          var parsed = new Signature(input);
          assert(parsed.r.eq(new BN(derAHex, 16)));
          assert(parsed.s.eqn(1));
          assert.strictEqual(parsed.recoveryParam, null);
          assert(!parsed.r.eq(sigA.r));

          assert.strictEqual(ec.verify(MESSAGE, input, keyA), false);
          var recovered = recoverOrNull(ec, MESSAGE, input, recA);
          assert(!recovered || !recovered.eq(pubA),
            'a text component must not recover the signer');
          assertRejected('recovery parameter for a text component',
            function() {
              ec.getKeyRecoveryParam(MESSAGE, input, pubA);
            });
        });

      it('gives DER precedence over conflicting r/s properties',
        function() {
          // The DER bytes encode sigA while the attached r/s properties
          // describe sigB. Every entry must keep acting on the DER reading.
          function withConflictingComponents(container) {
            container.r = sigB.r.toString(16);
            container.s = sigB.s.toString(16);
            return container;
          }

          var containers = [
            [ 'array', withConflictingComponents(derA.slice()) ],
            [ 'Uint8Array', withConflictingComponents(toUint8(derA)) ],
            [ 'array-like object',
              withConflictingComponents(toArrayLike(derA)) ],
          ];
          if (HAS_BUFFER) {
            containers.push(
              [ 'Buffer', withConflictingComponents(Buffer.from(derA)) ]);
          }

          containers.forEach(function(entry) {
            var label = entry[0];
            var input = entry[1];

            var parsed = new Signature(input);
            assert(parsed.r.eq(sigA.r), label);
            assert(parsed.s.eq(sigA.s), label);
            assert.strictEqual(parsed.recoveryParam, null, label);

            assert.strictEqual(ec.verify(MESSAGE, input, keyA), true, label);
            assert.strictEqual(
              ec.verify(OTHER_MESSAGE, input, keyB), false, label);
            assert(ec.recoverPubKey(MESSAGE, input, recA).eq(pubA), label);
            assert(!ec.recoverPubKey(OTHER_MESSAGE, input, recB).eq(pubB),
              label);
            assert.strictEqual(
              ec.getKeyRecoveryParam(MESSAGE, input, pubA), recA, label);
            assertRejected(
              'the discarded component reading (' + label + ')',
              function() {
                ec.getKeyRecoveryParam(OTHER_MESSAGE, input, pubB);
              });
          });
        });

      it('applies one interpretation to bytes that also carry components',
        function() {
          // The bytes fail strict DER parsing (a trailing octet) while the
          // attached r/s properties describe a valid sigA. Such an input is
          // ambiguous, so the requirement is not a particular winner but a
          // single, stable reading: every entry must act on the same
          // interpretation, and that reading must belong to this input (it
          // must not authenticate or recover keyB / the other message).
          var containers = [
            [ 'array', derA.slice() ],
            [ 'Uint8Array', toUint8(derA) ],
            [ 'array-like object', toArrayLike(derA) ],
          ];
          if (HAS_BUFFER)
            containers.push([ 'Buffer', Buffer.from(derA) ]);

          containers.forEach(function(entry) {
            var label = entry[0];
            var input = entry[1];

            // Append a trailing octet that strict DER forbids.
            if (Array.isArray(input)) {
              input = input.concat([ 0x00 ]);
            } else {
              var copy = toArrayLike(input);
              copy[copy.length] = 0x00;
              copy.length += 1;
              input = copy;
            }
            input.r = sigA.r.toString(16);
            input.s = sigA.s.toString(16);

            var parsed = null;
            try {
              parsed = new Signature(input);
            } catch (err) {
              parsed = null;
            }

            if (parsed === null) {
              // Rejected as bytes: no entry may still accept it.
              assertRejected('verify accepted rejected input (' + label + ')',
                function() {
                  ec.verify(MESSAGE, input, keyA);
                });
              assertRejected('recover accepted rejected input (' + label + ')',
                function() {
                  ec.recoverPubKey(MESSAGE, input, recA);
                });
              assertRejected(
                'recovery parameter accepted rejected input (' + label + ')',
                function() {
                  ec.getKeyRecoveryParam(MESSAGE, input, pubA);
                });
              return;
            }

            // Whatever was read, the parser and every other entry agree on
            // it: same r/s, same acceptance, same signer.
            if (parsed.r.eq(sigA.r) && parsed.s.eq(sigA.s)) {
              assert.strictEqual(ec.verify(MESSAGE, input, keyA), true, label);
              assert(ec.recoverPubKey(MESSAGE, input, recA).eq(pubA), label);
              assert.strictEqual(
                ec.getKeyRecoveryParam(MESSAGE, input, pubA), recA, label);
            } else {
              assert.notStrictEqual(
                verifyOrNull(ec, MESSAGE, input, keyA), true, label);
              assertRejected('recovery parameter for a foreign reading (' +
                label + ')', function() {
                ec.getKeyRecoveryParam(MESSAGE, input, pubA);
              });
            }
            // Either way this input never stands for keyB's signature.
            assert.strictEqual(
              verifyOrNull(ec, OTHER_MESSAGE, input, keyB), false, label);
          });
        });

      it('rejects every malformed DER encoding at every entry', function() {
        malformedEncodings(sigA.r, sigA.s).forEach(function(vector) {
          var bytes = vector.bytes;
          var hex = toHex(bytes);
          var name = vector.name;

          // A malformed byte sequence must not verify as the untouched
          // signature either; rejection is an error or a `false`, never a
          // quiet `true`.
          assert.notStrictEqual(verifyOrNull(ec, MESSAGE, bytes, keyA), true,
            name);
          assert.notStrictEqual(verifyOrNull(ec, MESSAGE, hex, keyA), true,
            name);

          assertRejected('parser accepted ' + name, function() {
            return new Signature(bytes);
          });
          assertRejected('hex parser accepted ' + name, function() {
            return new Signature(hex, 'hex');
          });
          assertRejected('verify accepted ' + name, function() {
            ec.verify(MESSAGE, bytes, keyA);
          });
          assertRejected('recover accepted ' + name, function() {
            ec.recoverPubKey(MESSAGE, bytes, recA);
          });
          assertRejected('recovery parameter accepted ' + name, function() {
            ec.getKeyRecoveryParam(MESSAGE, bytes, pubA);
          });
          assertRejected('hex verify accepted ' + name, function() {
            ec.verify(MESSAGE, hex, keyA);
          });
          assertRejected('hex recover accepted ' + name, function() {
            ec.recoverPubKey(MESSAGE, hex, recA, 'hex');
          });
          assertRejected('hex recovery parameter accepted ' + name,
            function() {
              ec.getKeyRecoveryParam(MESSAGE, hex, pubA, 'hex');
            });
        });
      });

      it('requires an explicit hex label before reading signature text',
        function() {
          // A hex string is text until the caller says it is hex; no entry
          // may silently reinterpret it as raw bytes to make sense of it.
          assertRejected('parser accepted an unlabelled hex string',
            function() {
              return new Signature(derAHex);
            });
          assertRejected('recover accepted an unlabelled hex string',
            function() {
              ec.recoverPubKey(MESSAGE, derAHex, recA);
            });
          assertRejected('recovery parameter accepted an unlabelled hex string',
            function() {
              ec.getKeyRecoveryParam(MESSAGE, derAHex, pubA);
            });

          var parsed = new Signature(derAHex, 'hex');
          assert(parsed.r.eq(sigA.r));
          assert(parsed.s.eq(sigA.s));
          assert(ec.recoverPubKey(MESSAGE, derAHex, recA, 'hex').eq(pubA));
          assert.strictEqual(
            ec.getKeyRecoveryParam(MESSAGE, derAHex, pubA, 'hex'), recA);
          assert.strictEqual(ec.verify(MESSAGE, derAHex, keyA), true);
        });

      it('keeps signature views sharing component storage in their scope',
        function() {
          // Both views are built from the very same BN objects, so they
          // share the underlying storage but not their declared scope.
          var sharedR = new BN(sigA.r);
          var sharedS = new BN(sigA.s);
          var withoutParam = new Signature({ r: sharedR, s: sharedS });
          var withParam = new Signature({
            r: sharedR,
            s: sharedS,
            recoveryParam: recA,
          });

          assert.strictEqual(withoutParam.r, sharedR);
          assert.strictEqual(withoutParam.s, sharedS);
          assert.strictEqual(withParam.r, sharedR);
          assert.strictEqual(withParam.s, sharedS);
          assert.strictEqual(withoutParam.recoveryParam, null);
          assert.strictEqual(withParam.recoveryParam, recA);

          // Brute-force discovery must not be cached into the view.
          assert.strictEqual(
            ec.getKeyRecoveryParam(MESSAGE, withoutParam, pubA), recA);
          assert.strictEqual(withoutParam.recoveryParam, null);
          // A view that declares its parameter keeps answering with it.
          assert.strictEqual(
            ec.getKeyRecoveryParam(MESSAGE, withParam, pubA), recA);

          assert.strictEqual(ec.verify(MESSAGE, withoutParam, keyA), true);
          assert(ec.recoverPubKey(MESSAGE, withoutParam, recA).eq(pubA));
          // `recoverPubKey` obeys the explicit recovery bit of this call,
          // not the parameter declared by the view.
          assert(!ec.recoverPubKey(MESSAGE, withParam, recA ^ 1).eq(pubA));

          assertRejected('recovery parameter for a foreign public key',
            function() {
              ec.getKeyRecoveryParam(MESSAGE, withoutParam, pubB);
            });

          // Nothing above rewrote the shared storage or either view.
          assert.strictEqual(withoutParam.recoveryParam, null);
          assert.strictEqual(withParam.recoveryParam, recA);
          assert(sharedR.eq(sigA.r));
          assert(sharedS.eq(sigA.s));
          assert.strictEqual(new Signature(withParam), withParam);
        });

      it('does not rewrite caller material on acceptance or failure',
        function() {
          var byteInputs = [
            [ 'array', derA.slice() ],
            [ 'Uint8Array', toUint8(derA) ],
            [ 'array-like object', toArrayLike(derA) ],
          ];
          if (HAS_BUFFER)
            byteInputs.push([ 'Buffer', Buffer.from(derA) ]);

          byteInputs.forEach(function(entry) {
            var label = entry[0];
            var input = entry[1];
            var snapshot = toHex(toUint8(input));

            assert.strictEqual(ec.verify(MESSAGE, input, keyA), true, label);
            assert(ec.recoverPubKey(MESSAGE, input, recA).eq(pubA), label);
            assert.strictEqual(
              ec.getKeyRecoveryParam(MESSAGE, input, pubA), recA, label);
            assert.strictEqual(ec.verify(MESSAGE, input, keyB), false, label);
            assert.strictEqual(toHex(toUint8(input)), snapshot, label);
          });

          var component = {
            r: sigA.r.toString(16),
            s: sigA.s.toString(16),
          };
          var componentR = component.r;
          var componentS = component.s;

          assert.strictEqual(ec.verify(MESSAGE, component, keyA), true);
          assert(ec.recoverPubKey(MESSAGE, component, recA).eq(pubA));
          assert.strictEqual(
            ec.getKeyRecoveryParam(MESSAGE, component, pubA), recA);
          assertRejected('foreign-key recovery from components', function() {
            ec.getKeyRecoveryParam(MESSAGE, component, pubB);
          });
          assert.strictEqual(component.r, componentR);
          assert.strictEqual(component.s, componentS);
          assert.deepStrictEqual(Object.keys(component).sort(), [ 'r', 's' ]);

          var view = new Signature({
            r: new BN(sigA.r),
            s: new BN(sigA.s),
            recoveryParam: recA,
          });
          var viewR = view.r.toString(16);
          var viewS = view.s.toString(16);

          assert.strictEqual(ec.verify(MESSAGE, view, keyA), true);
          ec.recoverPubKey(MESSAGE, view, recA ^ 1);
          // A view that declares its recovery parameter answers with that
          // declared value without inspecting the public key at all, so it
          // is not a claim about which key signed.
          assert.strictEqual(
            ec.getKeyRecoveryParam(MESSAGE, view, pubB), recA);
          assert.strictEqual(view.r.toString(16), viewR);
          assert.strictEqual(view.s.toString(16), viewS);
          assert.strictEqual(view.recoveryParam, recA);

          // A view with no declared parameter must brute-force against the
          // key it is given, and fail for a foreign key without caching.
          var undeclared = new Signature({
            r: new BN(sigA.r),
            s: new BN(sigA.s),
          });
          assertRejected('foreign-key recovery from an undeclared view',
            function() {
              ec.getKeyRecoveryParam(MESSAGE, undeclared, pubB);
            });
          assert.strictEqual(undeclared.recoveryParam, null);
          assert.strictEqual(
            ec.getKeyRecoveryParam(MESSAGE, undeclared, pubA), recA);
          assert.strictEqual(undeclared.recoveryParam, null);

          // A rejected parse leaves its input untouched as well.
          var malformed = derA.concat([ 0x00 ]);
          assertRejected('malformed parse', function() {
            return new Signature(malformed);
          });
          assert.strictEqual(toHex(malformed), toHex(derA) + '00');
          assert.strictEqual(new Signature(sigA), sigA);
        });

      it('keeps authentication and recovered identity tied to this input',
        function() {
          var tampered = {
            r: sigA.r.toString(16),
            s: sigA.s.addn(1).umod(n).toString(16),
          };

          assert.strictEqual(ec.verify(MESSAGE, tampered, keyA), false);
          var tamperedPoint = recoverOrNull(ec, MESSAGE, tampered, recA);
          assert(!tamperedPoint || !tamperedPoint.eq(pubA),
            'a tampered signature must not recover the signer');
          assertRejected('recovery parameter for a tampered signature',
            function() {
              ec.getKeyRecoveryParam(MESSAGE, tampered, pubA);
            });

          // Another valid signature is a different input and must not be
          // mistaken for this signer, while it stays valid for its own
          // message and key.
          assert.strictEqual(ec.verify(MESSAGE, derB, keyA), false);
          assert(!ec.recoverPubKey(MESSAGE, derB, recB).eq(pubA));
          assertRejected('recovery parameter of another signature', function() {
            ec.getKeyRecoveryParam(MESSAGE, derB, pubA);
          });
          assert(ec.recoverPubKey(OTHER_MESSAGE, derB, recB).eq(pubB));
          assert.strictEqual(
            ec.getKeyRecoveryParam(OTHER_MESSAGE, derB, pubB), recB);
        });
    });
  });
});
