'use strict';

var curves = require('./curves');
var utils = require('./utils');
var assert = utils.assert;

var EC = require('./ec');
var EDDSA = require('./eddsa');

/**
 * Instance-scoped cryptographic context.
 *
 * A context holds a private map of curve aliases and is the factory for the
 * signature (ECDSA / EdDSA) and key-agreement (ECDH) protocol instances.
 * Aliases registered on one context are invisible to every other context and
 * to the library-wide presets on `elliptic.curves`, so several applications
 * sharing the same elliptic installation can give the same supported curve
 * different names without interfering with each other.
 */
function Context() {
  if (!(this instanceof Context))
    return new Context();

  // alias -> name of the preset curve it is bound to
  this._aliases = {};
}
module.exports = Context;

/**
 * Bind an application-chosen name to an already supported curve.
 *
 * The alias always refers to the full cryptographic parameters of the
 * original preset curve; it never introduces or alters any curve parameter.
 * Re-registering an alias (whether against the same or a different curve),
 * shadowing a built-in preset name, or referencing an unsupported curve fails
 * explicitly instead of silently overriding anything.
 *
 * @param {String} alias - application-specific name
 * @param {String} curveName - name of a supported preset curve
 * @returns {Context} this, to allow chaining
 */
Context.prototype.registerAlias = function registerAlias(alias, curveName) {
  assert(typeof alias === 'string' && alias.length > 0,
    'Curve alias must be a non-empty string');
  assert(typeof curveName === 'string',
    'Alias must reference a supported curve name');
  assert(Object.prototype.hasOwnProperty.call(curves.presetNames, curveName),
    'Unknown curve ' + curveName);
  assert(!Object.prototype.hasOwnProperty.call(this._aliases, alias),
    'Curve alias ' + alias + ' is already registered');
  assert(!Object.prototype.hasOwnProperty.call(curves.presetNames, alias),
    'Alias ' + alias + ' conflicts with a built-in curve name');

  this._aliases[alias] = curveName;
  return this;
};

/**
 * Resolve a curve name through this context.
 *
 * Instance aliases take precedence over the library presets, while a plain
 * preset name keeps working exactly as it does without a context. The
 * returned value is the shared preset curve with its complete cryptographic
 * parameters.
 *
 * @param {String} name - alias or preset curve name
 * @returns {curves.PresetCurve}
 */
Context.prototype.getCurve = function getCurve(name) {
  assert(typeof name === 'string', 'Curve name must be a string');

  if (Object.prototype.hasOwnProperty.call(this._aliases, name))
    name = this._aliases[name];

  assert(Object.prototype.hasOwnProperty.call(curves.presetNames, name),
    'Unknown curve ' + name);

  return curves[name];
};

/**
 * Create an ECDSA / ECDH instance from an alias or preset curve name.
 *
 * @param {String} name - alias or preset curve name
 * @returns {EC}
 */
Context.prototype.ec = function ec(name) {
  return new EC(this.getCurve(name), this);
};

/**
 * Create an EdDSA instance from an alias or preset curve name.
 *
 * @param {String} name - alias or preset curve name
 * @returns {EDDSA}
 */
Context.prototype.eddsa = function eddsa(name) {
  return new EDDSA(this.getCurve(name), this);
};
