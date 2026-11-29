/* eslint-env node, mocha */
'use strict';

var assert = require('assert');
var elliptic = require('../');

describe('Context curve aliases', function() {
  var msg = [ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 ];

  it('should create independent contexts', function() {
    var a = new elliptic.Context();
    var b = new elliptic.Context();

    assert(a instanceof elliptic.Context);
    assert(b instanceof elliptic.Context);
    assert.notStrictEqual(a, b);
    assert.notStrictEqual(a._aliases, b._aliases);
  });

  it('should resolve an alias to the original preset curve', function() {
    var ctx = new elliptic.Context();
    ctx.registerAlias('app-curve', 'secp256k1');

    var preset = ctx.getCurve('app-curve');

    assert(preset instanceof elliptic.curves.PresetCurve);
    assert.strictEqual(preset, elliptic.curves.secp256k1);
  });

  it('should build an ECDSA instance on the aliased curve parameters', function() {
    var ctx = new elliptic.Context();
    ctx.registerAlias('app-curve', 'secp256k1');

    var ec = ctx.ec('app-curve');

    assert.strictEqual(ec.curve, elliptic.curves.secp256k1.curve);
    assert.strictEqual(ec.n, elliptic.curves.secp256k1.n);

    var key = ec.genKeyPair();
    var signature = key.sign(msg);

    assert(ec.keyFromPublic(key.getPublic('hex'), 'hex')
      .verify(msg, signature));
  });

  it('should support ECDH through an alias', function() {
    var ctx = new elliptic.Context();
    ctx.registerAlias('app-mont', 'curve25519');

    var ecdh = ctx.ec('app-mont');
    var a = ecdh.genKeyPair();
    var b = ecdh.genKeyPair();

    assert.equal(a.derive(b.getPublic()).toString(16),
      b.derive(a.getPublic()).toString(16));
  });

  it('should build an EdDSA instance on the aliased curve parameters',
    function() {
      var ctx = new elliptic.Context();
      ctx.registerAlias('app-ed', 'ed25519');

      var eddsa = ctx.eddsa('app-ed');

      assert.strictEqual(eddsa.curve, elliptic.curves.ed25519.curve);

      var secret = new Array(33).join('0');
      var key = eddsa.keyFromSecret(secret);
      var signature = key.sign(msg).toHex();

      assert(key.verify(msg, signature));
    });

  it('should keep each context aliases isolated', function() {
    var a = new elliptic.Context();
    var b = new elliptic.Context();

    a.registerAlias('shared-name', 'secp256k1');
    b.registerAlias('shared-name', 'p256');

    assert.strictEqual(a.ec('shared-name').curve,
      elliptic.curves.secp256k1.curve);
    assert.strictEqual(b.ec('shared-name').curve,
      elliptic.curves.p256.curve);

    assert.throws(function() {
      a.ec('only-in-b');
    }, /Unknown curve/);
  });

  it('should never mutate the library presets', function() {
    var ctx = new elliptic.Context();
    ctx.registerAlias('app-curve', 'secp256k1');

    assert(!Object.prototype.hasOwnProperty.call(elliptic.curves,
      'app-curve'));
    assert.throws(function() {
      new elliptic.ec('app-curve');
    }, /Unknown curve/);
  });

  it('should keep plain preset names working through a context', function() {
    var ctx = new elliptic.Context();

    assert.strictEqual(ctx.ec('p256').curve, elliptic.curves.p256.curve);
    assert.strictEqual(ctx.eddsa('ed25519').curve,
      elliptic.curves.ed25519.curve);
  });

  it('should fail when re-registering an existing alias', function() {
    var ctx = new elliptic.Context();
    ctx.registerAlias('app-curve', 'secp256k1');

    assert.throws(function() {
      ctx.registerAlias('app-curve', 'secp256k1');
    }, /already registered/);
    assert.throws(function() {
      ctx.registerAlias('app-curve', 'p256');
    }, /already registered/);
  });

  it('should fail when the alias shadows a built-in curve name', function() {
    var ctx = new elliptic.Context();

    assert.throws(function() {
      ctx.registerAlias('secp256k1', 'p256');
    }, /built-in/);
  });

  it('should fail when the target curve is not supported', function() {
    var ctx = new elliptic.Context();

    assert.throws(function() {
      ctx.registerAlias('app-curve', 'not-a-real-curve');
    }, /Unknown curve/);
  });

  it('should reject invalid alias names', function() {
    var ctx = new elliptic.Context();

    assert.throws(function() {
      ctx.registerAlias('', 'p256');
    }, /non-empty string/);
    assert.throws(function() {
      ctx.registerAlias(42, 'p256');
    }, /non-empty string/);
  });

  it('should fail on unknown names at instance creation', function() {
    var ctx = new elliptic.Context();

    assert.throws(function() {
      ctx.ec('missing');
    }, /Unknown curve/);
    assert.throws(function() {
      ctx.eddsa('missing');
    }, /Unknown curve/);
  });

  it('should return the context from registerAlias for chaining', function() {
    var ctx = new elliptic.Context();

    assert.strictEqual(ctx.registerAlias('a', 'p192'), ctx);
    assert.strictEqual(ctx.ec('a').curve, elliptic.curves.p192.curve);
  });

  it('should keep the legacy string constructors working', function() {
    assert(new elliptic.ec('secp256k1'));
    assert(new elliptic.eddsa('ed25519'));

    assert.throws(function() {
      new elliptic.ec('unknown-curve');
    }, /Unknown curve/);
    assert.throws(function() {
      new elliptic.eddsa('secp256k1');
    }, /ed25519/);
  });

  it('should accept a context in the string constructors as well', function() {
    var ctx = new elliptic.Context();
    ctx.registerAlias('app-curve', 'secp256k1');

    var ec = new elliptic.ec('app-curve', ctx);
    assert.strictEqual(ec.curve, elliptic.curves.secp256k1.curve);

    var eddsaCtx = new elliptic.Context();
    eddsaCtx.registerAlias('app-ed', 'ed25519');
    var eddsa = new elliptic.eddsa('app-ed', eddsaCtx);
    assert.strictEqual(eddsa.curve, elliptic.curves.ed25519.curve);
  });
});
