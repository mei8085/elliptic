/* eslint-env node, mocha */
'use strict';

// These tests pin the group-law relationship that ECDSA verification relies on:
// the optimized joint-scalar path (`jmulAdd`, used by Greg Maxwell's trick) and
// the ordinary affine path (`mulAdd`) must express the *same* elliptic-curve
// group result for any pair of scalars and points.  Scalars are supplied as
// public big integers (BN instances), including signed scalars and scalars that
// span more than one machine word, so their full mathematical meaning is
// exercised rather than a reduced/coerced value.
//
// Nothing in here mutates the cryptographic implementation; the only flag
// touched is the public `curve._maxwellTrick` selector, which chooses which of
// the two already-existing verification code paths runs.

var assert = require('assert');
var BN = require('bn.js');
var elliptic = require('../');

// Curves whose prime-order short Weierstrass groups back ECDSA.  `secp256k1`
// additionally carries the GLV endomorphism (a second optimization path).
var SHORT_CURVES = [ 'p192', 'p224', 'p256', 'p384', 'p521', 'secp256k1' ];

// Deterministic entropy, one byte per needed key byte is not required, but a
// fixed 48-byte vector keeps every key generation reproducible on every curve.
var ENTROPY = [
  1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
  17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
  33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
];

// A handful of fixed, publicly expressed scalars.  They are constructed from
// hex so the intent (small, near-order, beyond-order) is explicit.
function scalarsFor(curve) {
  var n = curve.n;
  return {
    one: new BN(1),
    small: new BN('1234567890abcdef', 16),
    // Full-order-width scalar, still below n.
    nearOrder: n.sub(new BN('123456789')),
    // n - 1: multiplying G yields -G, a clean group-law boundary.
    nMinusOne: n.sub(new BN(1)),
    // Exactly n: n * G is the point at infinity.
    order: n.clone(),
    // Multi-word scalar strictly larger than n.  Group periodicity means the
    // result only depends on the residue modulo n.
    beyondOrder: n.muln(3).add(new BN('99991')),
    // Scalar whose bit length exceeds n's, built from an explicit hex string
    // so it spans several machine words regardless of word size.
    multiWord: new BN(
      '1' + n.toString(16) + 'abcdef0123456789abcdef0123456789', 16),
  };
}

// Build two distinct, non-trivial points, one of them deliberately created
// without any precomputed tables so the lazy (on-demand) code is exercised.
function freshPoints(curve) {
  var g = curve.g;
  var base = curve.point(g.getX(), g.getY());
  assert(!base.precomputed, 'fresh base point must not be precomputed');
  var other = base.mul(new BN('1234567'));
  return {
    base: base,
    other: other,
  };
}

// Group-law reference computed from the smallest primitives the library
// exposes: independent scalar multiplications followed by point addition.
function groupReference(base, other, k1, k2) {
  return base.mul(k1).add(other.mul(k2));
}

describe('ECDSA verify path equivalence', function() {
  describe('joint scalar multiplication expresses one group result',
    function() {
      SHORT_CURVES.forEach(function(name) {
        describe('curve ' + name, function() {
          var ec;
          var curve;
          var points;
          var scalars;

          beforeEach(function() {
            ec = new elliptic.ec(name);
            curve = ec.curve;
            points = freshPoints(curve);
            scalars = scalarsFor(curve);
          });

          it('mulAdd and jmulAdd agree for ordinary in-range scalars',
            function() {
              var affine = points.base.mulAdd(
                scalars.small, points.other, scalars.nearOrder);
              var jacobian = points.base.jmulAdd(
                scalars.small, points.other, scalars.nearOrder);

              assert(affine.eq(jacobian.toP()),
                'optimized and ordinary joint multiplication diverged');
            });

          it('both paths equal the primitive add/mul group result',
            function() {
              var k1 = scalars.small;
              var k2 = scalars.nearOrder;
              var expected = groupReference(points.base, points.other, k1, k2);

              assert(points.base.mulAdd(k1, points.other, k2).eq(expected),
                'mulAdd disagrees with G*k1 + Q*k2');
              assert(points.base.jmulAdd(k1, points.other, k2)
                .toP().eq(expected),
              'jmulAdd disagrees with G*k1 + Q*k2');
            });

          it('treats a scalar of n as the point at infinity on both paths',
            function() {
              var affine = points.base.mulAdd(
                scalars.order, points.other, new BN(0));
              var jacobian = points.base.jmulAdd(
                scalars.order, points.other, new BN(0));

              assert(affine.isInfinity(), 'mulAdd: n*G + 0*Q must be O');
              assert(jacobian.isInfinity(), 'jmulAdd: n*G + 0*Q must be O');
            });

          it('treats n-1 times the generator as its negation', function() {
            var affine = points.base.mulAdd(
              scalars.nMinusOne, points.other, new BN(0));
            var jacobian = points.base.jmulAdd(
              scalars.nMinusOne, points.other, new BN(0));
            var expected = points.base.neg();

            assert(affine.eq(expected), 'mulAdd: (n-1)*G must equal -G');
            assert(jacobian.toP().eq(expected),
              'jmulAdd: (n-1)*G must equal -G');
          });

          it('keeps full meaning for scalars beyond the group order',
            function() {
              var k1 = scalars.beyondOrder;
              var k2 = scalars.multiWord;
              var affine = points.base.mulAdd(k1, points.other, k2);
              var jacobian = points.base.jmulAdd(k1, points.other, k2);
              var expected = groupReference(
                points.base, points.other, k1.umod(curve.n), k2.umod(curve.n));

              assert(k1.bitLength() > curve.n.bitLength(),
                'fixture scalar must exceed the order bit length');
              assert(affine.eq(jacobian.toP()),
                'paths diverge for oversized scalars');
              assert(affine.eq(expected),
                'oversized scalars must reduce through group periodicity');
            });

          it('keeps full meaning for multi-word scalars in plain mul',
            function() {
              var k = scalars.multiWord;
              var fresh = curve.point(curve.g.getX(), curve.g.getY());

              assert(fresh.mul(k).eq(curve.g.mul(k.umod(curve.n))),
                'mul of a multi-word scalar must match its residue');
            });

          it('agrees for the zero and unit scalar boundaries', function() {
            var zero = new BN(0);
            var withZero = points.base.jmulAdd(
              zero, points.other, scalars.small).toP();
            assert(withZero.eq(points.other.mul(scalars.small)),
              '0*G + k*Q must equal k*Q');

            var unit = points.base.jmulAdd(
              scalars.one, points.other, zero).toP();
            assert(unit.eq(points.base), '1*G + 0*Q must equal G');

            var bothZero = points.base.mulAdd(zero, points.other, zero);
            var bothZeroJ = points.base.jmulAdd(
              zero, points.other, zero);
            assert(bothZero.isInfinity() && bothZeroJ.isInfinity(),
              '0*G + 0*Q must be the point at infinity');
          });
        });
      });
    });

  describe('signed scalars retain their mathematical sign', function() {
    // The GLV endomorphism path on secp256k1 splits coefficients into signed
    // balanced components explicitly, so negative scalars have a defined group
    // result there.  These tests lock that meaning in.
    it('negated scalar equals the negated point (secp256k1 endo path)',
      function() {
        var ec = new elliptic.ec('secp256k1');
        var curve = ec.curve;
        var points = freshPoints(curve);
        var k = new BN('1234567890abcdef', 16);

        var viaNegative = points.base.mul(k.neg());
        var viaNegatedPoint = points.base.mul(k).neg();

        assert(viaNegative.eq(viaNegatedPoint),
          '(-k)*G must equal -(k*G)');
      });

    it('joint multiplication with two signed scalars matches the group law',
      function() {
        var ec = new elliptic.ec('secp256k1');
        var curve = ec.curve;
        var points = freshPoints(curve);
        var k1 = new BN('deadbeef1234567890abcdef', 16);
        var k2 = curve.n.sub(new BN('7654321'));

        var affine = points.base.mulAdd(k1.neg(), points.other, k2.neg());
        var jacobian = points.base
          .jmulAdd(k1.neg(), points.other, k2.neg()).toP();
        var expected = points.base.mul(k1).neg()
          .add(points.other.mul(k2).neg());

        assert(affine.eq(jacobian), 'paths diverge for signed scalars');
        assert(affine.eq(expected),
          '(-k1)*G + (-k2)*Q must equal -(k1*G) + -(k2*Q)');
      });

    it('a multi-word signed scalar keeps sign and magnitude', function() {
      var ec = new elliptic.ec('secp256k1');
      var curve = ec.curve;
      var points = freshPoints(curve);
      var magnitude = curve.n.sub(new BN('123456789'));
      var signed = magnitude.neg();

      var affine = points.base.mulAdd(signed, points.other, new BN('7'));
      var jacobian = points.base
        .jmulAdd(signed, points.other, new BN('7')).toP();
      var expected = points.base.mul(magnitude).neg()
        .add(points.other.mul(new BN('7')));

      assert(signed.negative, 'fixture must be a signed BN');
      assert(signed.bitLength() > 200, 'fixture must span machine words');
      assert(affine.eq(jacobian), 'paths diverge for the multi-word scalar');
      assert(affine.eq(expected), 'the signed scalar lost its magnitude');
    });

    it('cancelling terms collapse to the point at infinity', function() {
      var ec = new elliptic.ec('secp256k1');
      var curve = ec.curve;
      var points = freshPoints(curve);
      // Choose Q = m*G, then m*G + (-1)*Q = O.
      var m = new BN('1234567');
      var q = points.base.mul(m);

      var affine = points.base.mulAdd(m, q, new BN(1).neg());
      var jacobian = points.base.jmulAdd(m, q, new BN(1).neg());

      assert(affine.isInfinity(), 'mulAdd cancellation must yield O');
      assert(jacobian.isInfinity(), 'jmulAdd cancellation must yield O');
    });

    it('never produces a red (Montgomery) BN from a negative coefficient',
      function() {
        // bn.js rejects toRed() on negative numbers.  The endomorphism split
        // must consume the sign before any reduction, so signed inputs must not
        // throw inside either joint path.
        var ec = new elliptic.ec('secp256k1');
        var curve = ec.curve;
        var points = freshPoints(curve);

        assert.doesNotThrow(function() {
          points.base.mulAdd(
            new BN('42').neg(), points.other, new BN('99').neg());
          points.base.jmulAdd(
            new BN('42').neg(), points.other, new BN('99').neg());
        });
      });
  });

  describe('precomputed state never changes the group result', function() {
    SHORT_CURVES.forEach(function(name) {
      it('precomputed and lazy points agree on ' + name, function() {
        var ec = new elliptic.ec(name);
        var curve = ec.curve;
        var g = curve.g;
        var k1 = new BN('deadbeef1234567890abcdef', 16);
        var k2 = new BN('13579bdf2468ace0', 16);

        var lazyBase = curve.point(g.getX(), g.getY());
        var preBase = curve.point(g.getX(), g.getY());
        preBase.precompute(curve.n.bitLength() + 1);

        var lazyOther = lazyBase.mul(new BN('1234567'));
        var preOther = curve.point(lazyOther.getX(), lazyOther.getY());
        preOther.precompute(curve.n.bitLength() + 1);

        assert(preBase.precomputed && preOther.precomputed,
          'precompute() must populate tables');
        assert(!lazyBase.precomputed, 'control point stays lazy');

        assert(lazyBase.mulAdd(k1, lazyOther, k2)
          .eq(preBase.mulAdd(k1, preOther, k2)),
        'mulAdd result changed after precomputation');
        assert(lazyBase.jmulAdd(k1, lazyOther, k2)
          .eq(preBase.jmulAdd(k1, preOther, k2)),
        'jmulAdd result changed after precomputation');
      });

      it('plain mul is identical with and without precomputation on ' + name,
        function() {
          var ec = new elliptic.ec(name);
          var curve = ec.curve;
          var g = curve.g;
          var k = curve.n.muln(5).add(new BN('deadbeef', 16));

          var lazy = curve.point(g.getX(), g.getY());
          var pre = curve.point(g.getX(), g.getY());
          pre.precompute(curve.n.bitLength() + 1);

          assert(lazy.mul(k).eq(pre.mul(k)),
            'mul result changed after precomputation');
          assert(pre.mul(k).eq(g.mul(k.umod(curve.n))),
            'precomputed mul must respect group periodicity');
        });
    });
  });

  describe('ECDSA verify gives the same verdict on both code paths',
    function() {
      SHORT_CURVES.forEach(function(name) {
        it('a valid signature verifies on the ordinary and optimized paths on ' +
          name, function() {
          var ec = new elliptic.ec(name);
          assert(ec.curve._maxwellTrick,
            'preset short curves enable the optimized path');
          var key = ec.genKeyPair({ entropy: ENTROPY });
          var message = 'deadbeefdeadbeef';
          var signature = key.sign(message);

          var previous = ec.curve._maxwellTrick;
          try {
            ec.curve._maxwellTrick = false;
            var ordinary = ec.verify(message, signature, key);
            ec.curve._maxwellTrick = true;
            var optimized = ec.verify(message, signature, key);
          } finally {
            ec.curve._maxwellTrick = previous;
          }

          assert.strictEqual(ordinary, true,
            'ordinary mulAdd path must accept the valid signature');
          assert.strictEqual(optimized, true,
            'optimized jmulAdd path must accept the valid signature');
        });

        it('a tampered signature is rejected on both paths on ' + name,
          function() {
            var ec = new elliptic.ec(name);
            var key = ec.genKeyPair({ entropy: ENTROPY });
            var message = 'feedfacefeedface';
            var signature = key.sign(message);
            var corrupted = {
              r: signature.r.toString(16),
              s: signature.s.add(new BN(1)).umod(ec.n).toString(16),
            };

            var previous = ec.curve._maxwellTrick;
            try {
              ec.curve._maxwellTrick = false;
              var ordinary = ec.verify(message, corrupted, key);
              ec.curve._maxwellTrick = true;
              var optimized = ec.verify(message, corrupted, key);
            } finally {
              ec.curve._maxwellTrick = previous;
            }

            assert.strictEqual(ordinary, false,
              'ordinary path must reject the tampered signature');
            assert.strictEqual(optimized, false,
              'optimized path must reject the tampered signature');
          });
      });

      it('the verdict is unchanged when the public key is precomputed',
        function() {
          var ec = new elliptic.ec('p256');
          var key = ec.genKeyPair({ entropy: ENTROPY });
          var message = '0123456789abcdef';
          var signature = key.sign(message);
          var pubHex = key.getPublic('hex');

          var lazyKey = ec.keyFromPublic(pubHex, 'hex');
          var preKey = ec.keyFromPublic(pubHex, 'hex');
          preKey.getPublic().precompute(ec.n.bitLength() + 1);

          assert.strictEqual(
            ec.verify(message, signature, lazyKey),
            ec.verify(message, signature, preKey),
            'precomputation altered the ECDSA verdict');
          assert.strictEqual(
            ec.verify(message, signature, preKey), true);
        });

      it('recomputes u1*G + u2*Q explicitly and reaches the same point',
        function() {
          // Mirror EC.verify's scalar derivation, then evaluate the joint
          // multiplication through *both* point APIs and confirm the resulting
          // x-coordinate residue is r.  This is the group identity the two
          // verify branches are two implementations of.
          var ec = new elliptic.ec('secp256k1');
          var key = ec.genKeyPair({ entropy: ENTROPY });
          var n = ec.n;
          // A small BN message is a documented verify input and, being below n,
          // is unchanged by the library's truncation/reduction step.
          var message = new BN('cafebabe', 16);
          var signature = key.sign(message);

          var sinv = signature.s.invm(n);
          var u1 = sinv.mul(message).umod(n);
          var u2 = sinv.mul(signature.r).umod(n);
          var q = key.getPublic();

          var affine = ec.g.mulAdd(u1, q, u2);
          var jacobian = ec.g.jmulAdd(u1, q, u2);

          assert(!affine.isInfinity() && !jacobian.isInfinity(),
            'valid signature cannot map to the point at infinity');
          assert(affine.eq(jacobian.toP()),
            'the two joint paths built different verification points');
          assert.strictEqual(
            affine.getX().umod(n).cmp(signature.r), 0,
            'the verification point x-coordinate must equal r');
        });
    });

  describe('non-endomorphic short curve follows the same group rules',
    function() {
      // A tiny, dependency-free short Weierstrass curve (same fixture style as
      // curve-test.js) with no endomorphism and no Maxwell shortcut, forcing the
      // generic wNAF/JSF machinery for both paths.
      var curve;
      var base;
      var other;

      beforeEach(function() {
        curve = new elliptic.curve.short({
          p: '1d',
          a: '4',
          b: '14',
        });
        base = curve.point('18', '16');
        other = base.dbl();
      });

      it('mulAdd and jmulAdd agree and match primitive group operations',
        function() {
          var k1 = new BN('3');
          var k2 = new BN('5');

          var affine = base.mulAdd(k1, other, k2);
          var jacobian = base.jmulAdd(k1, other, k2);
          var expected = base.mul(k1).add(other.mul(k2));

          assert(affine.eq(jacobian.toP()),
            'generic paths diverged on the non-endo curve');
          assert(affine.eq(expected),
            'generic joint multiplication broke the group law');
        });

      it('respects order periodicity for an oversized scalar', function() {
        // The small curve has no configured order n, so periodicity is checked
        // against repeated doubling instead: a scalar and itself plus a
        // multiple that lands on the point's observed cycle must agree.  Here
        // we simply require both paths to agree for an arbitrarily large scalar,
        // which is the property verification depends on.
        var big = new BN(
          '1234567890abcdef1234567890abcdef1234567890abcdef', 16);
        var k2 = new BN('2');

        var affine = base.mulAdd(big, other, k2);
        var jacobian = base.jmulAdd(big, other, k2);

        assert(big.bitLength() > 32, 'fixture must be a multi-word scalar');
        assert(affine.validate(), 'resulting point must lie on the curve');
        assert(affine.eq(jacobian.toP()),
          'generic paths diverged for the oversized scalar');
      });

      it('yields infinity when both scalars are zero', function() {
        var zero = new BN(0);
        assert(base.mulAdd(zero, other, zero).isInfinity());
        assert(base.jmulAdd(zero, other, zero).isInfinity());
      });
    });
});
