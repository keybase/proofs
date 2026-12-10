schema = require '../../lib/schema3'
parse3 = require '../../lib/parse3'
{pack,unpack} = require 'purepack'

# These collide with Object.prototype and with lookups like obj[k] /
# obj.hasOwnProperty(k).
_object_proto_names = [
  "__proto__"
  "constructor"
  "hasOwnProperty"
  "isPrototypeOf"
  "propertyIsEnumerable"
  "toLocaleString"
  "toString"
  "valueOf"
]
# "Weird key names" - Object prototype keys but handled by schema3 library.
# With the exception of __proto__ - this one is banned because it requires
# extra care to get right and has more footguns. See src/schema3.iced
# is_reserved_key_name
_weird_key_names = (n for n in _object_proto_names when n isnt "__proto__")

exports.prototype_pollution_json = (T, cb) ->
  # parsing "__proto__" property should not change resulting object's
  # prototype.
  obj = JSON.parse('{"__proto__":1}')
  T.assert Object.getPrototypeOf(obj) is Object.prototype, "is Object.prototype"
  T.assert Object::hasOwnProperty.call(obj, '__proto__'), "hasOwnProperty __proto__"

  cb null

exports.prototype_pollution_purepack = (T, cb) ->
  # purepack does not allow __proto__ keys, although accidentially.

  # Create a purepack with aaaaaaaaa property
  aaa = Buffer.from (pack { aaaaaaaaa : 1 })

  # Sanity check, 'aaaaaaaaa' is just a normal key in an unpacked object.
  obj = unpack aaa
  T.assert Object.getPrototypeOf(obj) is Object.prototype, "is Object.prototype"
  T.assert Object::hasOwnProperty.call(obj, 'aaaaaaaaa'), "hasOwnProperty aaaaaaaaa"

  # Str-replace aaaaaaaaa into __proto__
  bin = Buffer.from(aaa.toString('binary').replace('aaaaaaaaa', '__proto__'), 'binary')
  err = null
  try
    unpack(bin)
  catch e
    err = e
  T.assert err?
  T.equal err?.message, "duplicate key '__proto__'"

  cb null

exports.or_combinator = (T, cb) ->
  schm = schema.or([
    schema.dict({
      name : schema.string()
      username : schema.string()
    })
    schema.dict({
      protocol : schema.string()
      hostname : schema.string()
    })
  ])

  err = schm.check { name : "reddit", username : "alice" }
  T.assert not err?, "object matching first term is accepted"

  err = schm.check { protocol : "https:", hostname : "example.com" }
  T.assert not err?, "object matching second term is accepted"

  err = schm.check { invalid : 1, obj : 2 }
  T.assert err?, "object matching no term is rejected"
  T.equal err?.message, "At <top>: no structure worked"

  cb null

exports.required_null_rejected = (T, cb) ->
  for val in [null, undefined]
    err = schema.array(schema.obj()).check [val]
    T.assert err?, "array of obj() rejects null"
    T.equal err?.message, "At <top>.0: value cannot be null"

    err = schema.array(schema.string()).check [val]
    T.assert err?, "array of obj() rejects null"
    T.equal err?.message, "At <top>.0: value cannot be null"

    err = schema.struct([schema.obj()]).check [val]
    T.assert err?, "struct of obj() rejects null"
    T.equal err?.message, "At <top>.0: value cannot be null"

    err = schema.struct([schema.string()]).check [val]
    T.assert err?, "struct of obj() rejects null"
    T.equal err?.message, "At <top>.0: value cannot be null"

    err = schema.dict({ x : schema.obj() }).check { x : val }
    T.assert err?, "dict required obj() null is rejected"
    T.equal err?.message, "At <top>.x: value cannot be null"

    err = schema.dict({ x : schema.string() }).check { x : val }
    T.assert err?, "dict required string null is rejected"
    T.equal err?.message, "At <top>.x: value cannot be null"

    err = schema.dict({ x : schema.string().optional() }).check { x : val }
    T.assert not err?, "dict optional string null is accepted"

  cb null

exports.dict_missing_mandatory_key = (T, cb) ->
  schm = schema.dict({
    n : schema.string().name("name")
    nick : schema.string().optional()
  })

  err = schm.check { n : "alice" }
  T.assert not err?, "optional key may be omitted"

  err = schm.check { nick : "a" }
  T.assert err?, "missing mandatory key is rejected"
  T.equal err?.message, "At <top>.n: key is missing but is mandatory"

  err = schm.check {}
  T.assert err?, "empty dict missing mandatory key is rejected"
  T.equal err?.message, "At <top>.n: key is missing but is mandatory"

  localized = schm.debug_localize { n : "alice" }
  T.equal localized.name, "alice", "debug_localize uses schema names"
  T.assert not localized.n?, "short key is replaced"

  cb null

exports.string_enum_rejects_unknown_weird_names = (T, cb) ->
  schm = schema.string_enum ["in_person", "proofs", "video"]
  err = schm.check "video"
  T.assert not err?, "listed enum value is accepted"

  err = schm.check "nope"
  T.assert err?, "unknown enum value is rejected"

  # Make sure that Object prototype names are not bugging out with string enum check.
  for name in _object_proto_names
    err = schm.check name
    T.assert err?, "#{name} is not an enum value just because it is a prototype name"
    T.assert (err?.message.indexOf("unknown enum value") >= 0), "#{name} error message"

  cb null

exports.string_enum_allows_weird_names = (T, cb) ->
  for name in _weird_key_names
    # Allow a string enum with weird name.
    schm = schema.string_enum [name]
    # And it can also be checked properly
    err = schm.check name
    T.assert not err?, "#{name} can be an enum value"
    err = schm.check "nope"
    T.assert err?, "other values still rejected next to #{name}"

  # Do not allow banned __proto__ name.
  threw = null
  try
    schema.string_enum ["__proto__"]
  catch e
    threw = e
  T.assert threw?, "__proto__ is not a valid enum value"
  T.equal threw?.message, "enum value is not allowed: __proto__"

  cb null

exports.dict_rejects_unknown_weird_keys = (T, cb) ->
  schm = schema.dict { name : schema.string() }
  err = schm.check { name : "ok" }
  T.assert not err?, "valid dict is accepted"

  err = schm.check { name : "ok", extra : 1 }
  T.assert err?, "unknown key is rejected"
  T.equal err?.message, "At <top>.extra: key is not supported"

  # Allow weird key names to be checked against the schema, they are just not
  # defined as dict fields and payloads with these fields are correctly
  # rejected. They are not rejected / banned, and are treated as any other name
  # (also see next test).
  for name in _weird_key_names
    obj = JSON.parse "{\"name\":\"ok\",\"#{name}\":1}"
    err = null
    threw = null
    try
      err = schm.check obj
    catch e
      threw = e
    T.assert not threw?, "#{name} should not throw"
    T.assert err?, "#{name} extra key is not a schema field"
    T.equal err?.message, "At <top>.#{name}: key is not supported"

  obj = JSON.parse '{"name":"ok","__proto__":1}'
  err = schm.check obj
  T.assert err?, "__proto__ extra key is rejected"
  T.equal err?.message, "At <top>.__proto__: key name is not allowed"

  schm = schema.dict({ name : schema.string() }).allow_extra_keys()
  obj = JSON.parse '{"name":"ok","constructor":1}'
  err = schm.check obj
  T.assert not err?, "constructor extra key is allowed when extra keys are allowed"

  obj = JSON.parse '{"name":"ok","__proto__":1}'
  err = schm.check obj
  T.assert err?, "__proto__ is rejected even with allow_extra_keys"
  T.equal err?.message, "At <top>.__proto__: key name is not allowed"

  cb null

exports.dict_weird_schema_keys = (T, cb) ->
  # Weird keys can be used in the schema as well, and objects with these
  # keys can be checked against the schemas.
  for name in _weird_key_names
    keys = {}
    keys[name] = schema.string()
    schm = schema.dict keys

    own = JSON.parse "{\"#{name}\":\"ok\"}"
    err = schm.check own
    T.assert not err?, "own #{name} key is accepted"

    err = schm.check {}
    T.assert err?, "inherited #{name} does not satisfy a required schema key"
    T.equal err?.message, "At <top>.#{name}: key is missing but is mandatory"

    localized = schm.debug_localize {}
    T.assert not Object::hasOwnProperty.call(localized, name), "debug_localize ignores inherited #{name}"
    localized = schm.debug_localize own
    T.equal localized[name], "ok", "own #{name} key is localized"

    schm = schema.dict { name : schema.string() }
    schm.set_key name, schema.string()
    obj = JSON.parse "{\"name\":\"ok\",\"#{name}\":\"ok\"}"
    err = schm.check obj
    T.assert not err?, "set_key can install #{name}"

  # With the exception of __proto__ which is rejected in the schema construction stage.
  keys = {}
  Object.defineProperty keys, "__proto__", { value : schema.string(), enumerable : true }
  threw = null
  try
    schema.dict keys
  catch e
    threw = e
  T.assert threw?, "__proto__ is not a valid schema key"
  T.equal threw?.message, "schema key name is not allowed: __proto__"

  schm = schema.dict { name : schema.string() }
  threw = null
  try
    schm.set_key "__proto__", schema.string()
  catch e
    threw = e
  T.assert threw?, "set_key rejects __proto__"
  T.equal threw?.message, "schema key name is not allowed: __proto__"

  cb null

# Deep enough that coercing it to a string overflows the stack.
s_deep_array = do ->
  a = []
  for i in [0...100000]
    a = [a]
  a
# Same as deep array, but in string form. JSON.stringify of that value overflows
# the stack.
s_deep_array_str = '['.repeat(10000) + '[]' + ']'.repeat(10000)
# Deep enough that JSON.stringify overflows the stack. Object toString does not
# walk it.
s_deep_obj = do ->
  o = {}
  for i in [0...10000]
    o = { a : o }
  o
# Key long enough to blow up a path or an error string.
s_long_key_obj = {}
s_long_key_obj['k'.repeat(10000)] = 1
# 👍 is one code point and two UTF-16 code units. string length counts code units.
s_emoji = '\uD83D\uDC4D'
weird_inputs = [
  [ "deeply nested array", s_deep_array ]
  [ "deeply nested array string", s_deep_array_str ]
  [ "deeply nested array string syntax error", s_deep_array_str.slice(0,-1) ]
  [ 'object w/ nested array', { x : s_deep_array } ]
  [ 'object w/ nested array 2', { toString : s_deep_array } ]
  [ 'noncallable toString', { toString : 1 } ]
  # Number() throws when both toString and valueOf are non-functions, and a
  # deep array on either one overflows if it is actually invoked.
  [ 'noncallable valueOf', { valueOf : 1 } ]
  [ 'noncallable toString and valueOf', { toString : 1, valueOf : 1 } ]
  [ 'null valueOf', { valueOf : null } ]
  [ 'null toString', { toString : null } ]
  [ 'valueOf deep array', { valueOf : s_deep_array } ]
  [ 'toString and valueOf deep array', { toString : s_deep_array, valueOf : s_deep_array } ]
  # Catch code that is not careful when checking if object is an array and
  # checks `length` unconditionally. A string or infinite length changes the
  # loop; 1e309 is Infinity.
  [ 'object with "length" 1', { length : 1} ]
  [ 'object with "length" 1000', { length : 1000} ]
  [ 'indexed keys', { '0' : 'a', '1' : 'b' } ]
  [ 'indexed keys with length', { '0' : 'a', length : 2 } ]
  [ 'string length', { length : '1000' } ]
  [ 'negative length', { length : -1 } ]
  [ 'fractional length', { length : 1.5 } ]
  [ 'null length', { length : null } ]
  [ 'true length', { length : true } ]
  [ 'infinite length', { length : 1e309 } ]
  [ 'length pointing at a deep array', { length : 1, '0' : s_deep_array } ]
  # is_int coerces with Number before checking typeof, and accepts every
  # finite whole double. The strings and arrays are what that coercion would
  # accept if the typeof check moved.
  [ 'zero', 0 ]
  [ 'negative zero', JSON.parse('-0') ]
  [ 'negative one', -1 ]
  [ 'one and a half', 1.5 ]
  [ 'tiny fraction', 1e-10 ]
  [ 'max safe integer', 9007199254740991 ]
  [ 'integer past the safe range', 9007199254740993 ]
  [ 'finite huge integer', 1e308 ]
  [ 'overflow to Infinity', JSON.parse('1e309') ]
  [ 'overflow to -Infinity', JSON.parse('-1e309') ]
  [ 'numeric string', '123' ]
  [ 'numeric string with space', ' 123' ]
  [ 'empty string', '' ]
  [ 'hex-looking number string', '0x10' ]
  [ 'exponent string', '1e2' ]
  [ 'overflow exponent string', '1e309' ]
  [ 'empty array', [] ]
  [ 'array of zero', [0] ]
  [ 'array of one', [1] ]
  [ 'array of two numbers', [1, 2] ]
  # Keys JSON.parse keeps. Dots make a "."-joined path look nested. __proto__
  # has to be parsed: an object literal would set [[Prototype]] instead.
  # \u043e is a Cyrillic o, so the key only looks like __proto__.
  [ 'empty key', { '' : 1 } ]
  [ 'empty key empty string', { '' : '' } ]
  [ 'dotted key', { 'a.b' : 1 } ]
  [ 'dotted index key', { 'a.0' : 1 } ]
  [ 'newline key', { '\n' : 1 } ]
  [ 'space key', { ' ' : 1 } ]
  [ 'nul key', { '\u0000' : 1 } ]
  [ 'own __proto__ null', JSON.parse('{"__proto__":null}') ]
  [ 'own __proto__ object', JSON.parse('{"__proto__":{"admin":true}}') ]
  [ 'nested own __proto__', JSON.parse('{"a":{"__proto__":1}}') ]
  [ 'constructor.prototype', { constructor : { prototype : { admin : true } } } ]
  [ 'long key', s_long_key_obj ]
  [ 'lookalike __proto__ key', { '__pr\u043eto__' : 1 } ]
  # Empty and null shapes.
  [ 'empty object', {} ]
  [ 'array of empty object', [{}] ]
  [ 'array of empty array', [[]] ]
  [ 'object with empty array', { a : [] } ]
  [ 'object with empty object', { a : {} } ]
  [ 'array of null', [null] ]
  [ 'array of empty string', [''] ]
  [ 'null property', { a : null } ]
  [ 'array of null property', { a : [null] } ]
  [ 'empty string property', { a : '' } ]
  # Strings that bother string checks, hex convert, or UTF-16 length.
  [ 'space string', ' ' ]
  [ 'nul string', '\u0000' ]
  [ 'lone surrogate', '\uD800' ]
  [ 'bom string', '\uFEFF' ]
  [ 'emoji', s_emoji ]
  [ 'emoji run', s_emoji.repeat(10000) ]
  [ 'string true', 'true' ]
  [ 'string null', 'null' ]
  [ 'string array', '[]' ]
  [ 'string object', '{}' ]
  [ 'hex zero', '0' ]
  [ 'bad hex', 'gg' ]
  [ 'odd hex', 'abc' ]
  [ 'upper hex', 'AA' ]
  [ '0x hex', '0x10' ]
  [ 'deeply nested object', s_deep_obj ]
  [ 'true', true ]
  [ 'false', false ]
  [ 'null', null ]
  [ 'string', 'hello' ]
  [ 'one-element array', ['a'] ]
  # May come from purepack
  [ 'buffer', Buffer.from('hello') ]
]

# is_* predicates should return a boolean. dearmor_dict, unpack_dict, and unhex
# throw on bad input, so they are out of this loop. is_hex takes a length; the
# value does not matter here.
exports.test_parse = (T, cb) ->
  for name, fn of parse3
    continue unless typeof fn is 'function'
    continue unless name.startsWith 'is_'
    for [label, value] in weird_inputs
      threw = null
      try
        if name is 'is_hex'
          fn value, 16
        else
          fn value
      catch e
        threw = e
      T.assert not threw?, "#{name} threw on #{label}: #{threw?.message}"
      break if threw
  cb null

exports.test_is_dict = (T, cb) ->
  {is_dict} = parse3
  T.assert is_dict({})
  T.assert is_dict({ a : 1 })
  T.assert is_dict({ a : 1, b : { c : 2 } })

  T.assert not is_dict([])
  T.assert not is_dict([1,2,3])
  T.assert not is_dict(Buffer.from('test'))
  T.assert not is_dict(0)
  T.assert not is_dict('hello')
  T.assert not is_dict(undefined)
  T.assert not is_dict(null)
  T.assert not is_dict(new Uint8Array())
  T.assert not is_dict(/hello/)
  T.assert not is_dict(new Date())

  # Prototype is explicitely checked, mostly to rule out Buffers, Uint8Arrays
  # etc.
  obj = {}
  parent = { foo : 'bar' }
  T.assert not is_dict(Object.setPrototypeOf(obj, parent))

  # Sketchy, but still dicts:
  T.assert is_dict(JSON.parse('{"__proto__":1}'))
  T.assert is_dict({ toString: 1 })

  cb null

exports.test_is_int = (T, cb) ->
  {is_int} = parse3
  T.assert is_int(0)
  T.assert is_int(1)
  T.assert is_int(Number.MAX_SAFE_INTEGER)
  # -0 >= 0, and it is a safe integer.
  T.assert is_int(JSON.parse('-0'))

  T.assert not is_int(-1)
  T.assert not is_int(1.5)
  T.assert not is_int(Number.MAX_SAFE_INTEGER + 1)
  T.assert not is_int(1e308)
  T.assert not is_int(Infinity)
  T.assert not is_int(NaN)

  # Number('123') and Number([1]) are integers. is_int must not coerce.
  T.assert not is_int('123')
  T.assert not is_int('1e2')
  T.assert not is_int([1])
  T.assert not is_int(null)
  T.assert not is_int(undefined)
  T.assert not is_int(true)
  # Number() throws when both toString and valueOf are non-functions.
  T.assert not is_int({ toString : 1, valueOf : 1 })

  cb null


exports.test_dearmor_dict = (T, cb) ->
  out = parse3.dearmor_dict {}
  T.equal Object.keys(out).length, 0, "empty object is accepted"

  out = parse3.dearmor_dict { hi : "aGk=", empty : "" }
  T.assert Buffer.isBuffer(out.hi), "canonical value is a buffer"
  T.equal out.hi.toString(), "hi", "canonical value decodes"
  T.assert Buffer.isBuffer(out.empty) and out.empty.length is 0, "empty string is canonical"

  for [label, value] in [
    [ "null", null ]
    [ "array", [] ]
    [ "string", "aGk=" ]
    [ "number", 1 ]
  ]
    err = null
    try
      parse3.dearmor_dict value
    catch e
      err = e
    T.assert err?, "#{label} is rejected"
    T.equal err?.message, "need an object of encodings"

  # Missing padding and an embedded space both decode, then fail the round trip.
  for [label, value] in [
    [ "unpadded", "YQ" ]
    [ "embedded space", "aG k=" ]
  ]
    err = null
    try
      parse3.dearmor_dict { hi : value }
    catch e
      err = e
    T.assert err?, "#{label} base64 is rejected"
    T.equal err?.message, "non-canonical base64-encoding in hi"

  # Buffer.from accepts an array of bytes, then the round trip fails.
  err = null
  try
    parse3.dearmor_dict { hi : [104, 105] }
  catch e
    err = e
  T.assert err?, "array value is rejected"
  T.equal err?.message, "non-canonical base64-encoding in hi"

  # Buffer.from throws before the canonical check when the value is not a
  # string, Buffer, or array.
  for [label, value] in [
    [ "number", 1 ]
    [ "null", null ]
    [ "object", { toString : 1 } ]
  ]
    err = null
    try
      parse3.dearmor_dict { hi : value }
    catch e
      err = e
    T.assert err?, "#{label} value is rejected"
    T.assert (err instanceof TypeError), "#{label} value throws TypeError"

  cb null

exports.test_unpack_dict = (T, cb) ->
  out = parse3.unpack_dict {}
  T.equal Object.keys(out).length, 0, "empty object is accepted"

  packed = pack { a : 1 }
  out = parse3.unpack_dict { obj : packed, n : pack 7 }
  T.equal out.obj.a, 1, "packed object unpacks"
  T.equal out.n, 7, "packed number unpacks"

  for [label, value] in [
    [ "null", null ]
    [ "array", [] ]
    [ "string", "hi" ]
    [ "number", 1 ]
  ]
    err = null
    try
      parse3.unpack_dict value
    catch e
      err = e
    T.assert err?, "#{label} is rejected"
    T.equal err?.message, "need an object of packed objects"

  # Both unpack, then the repack is shorter than the input.
  # "hello" starts with a positive fixint, so the leftover bytes are ignored.
  for [label, value] in [
    [ "trailing byte", Buffer.concat [packed, Buffer.from [0]] ]
    [ "fixint with leftover bytes", Buffer.from "hello" ]
  ]
    err = null
    try
      parse3.unpack_dict { obj : value }
    catch e
      err = e
    T.assert err?, "#{label} is rejected"
    T.equal err?.message, "strict decoding requirement failed"

  for [label, value] in [
    [ "truncated buffer", packed.slice 0, packed.length - 1 ]
    [ "empty buffer", Buffer.alloc 0 ]
    [ "number", 1 ]
    [ "null", null ]
    [ "object", { toString : 1 } ]
  ]
    err = null
    try
      parse3.unpack_dict { obj : value }
    catch e
      err = e
    T.assert err?, "#{label} value is rejected"
    T.equal err?.message, "read off end of buffer"

  err = null
  try
    parse3.unpack_dict { obj : "hi" }
  catch e
    err = e
  T.assert err?, "string value is rejected"
  T.assert (err instanceof TypeError), "string value throws TypeError"

  cb null
