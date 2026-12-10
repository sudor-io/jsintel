#!/usr/bin/env python3
"""Regression fixtures in the layout javascript-obfuscator produces (written by hand, no tool
output copied): a string array encoded with the obfuscator's base64 alphabet, a decoder with an
index offset, and a rotation — by checksum (2.x and later) or by a fixed count (1.x). The
checksum target is computed here, so the files behave in Node exactly as described in
tests/deobf.rs. Run from this directory to regenerate both files."""
import base64, math
def enc(s):
    b = base64.b64encode(s.encode()).decode().rstrip('=')
    return ''.join(c.lower() if c.isupper() else c.upper() if c.islower() else c for c in b)
def pint(s):
    import re
    m = re.match(r'\s*([+-]?\d+)', s); return float(m.group(1)) if m else float('nan')
A = ['https://api.example.test/v2/users', 'Authorization', 'token ghp_R8tq2LmZx7KwVb3NfY6pHs1JdC9aE4uGo0Xi', '241680xYzAbc', '1154qrstu', '9wvFtq', 'POST', 'Content-Type', 'application/json']
OFF = 0x1a0
i3, i4, i5 = OFF+3, OFF+4, OFF+5
target = pint(A[3])/1 + -pint(A[4])/2*(pint(A[5])/3)
assert target == int(target), target
r = 4
stored = A[-r:] + A[:-r]
arr = ','.join("'%s'" % enc(s) for s in stored)
b64 = ("var _0xb64=function(_0xs){var _0xc='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';var _0xo='',_0xu='';"
       "for(var _0xbc=0x0,_0xbs,_0xbf,_0xi=0x0;_0xbf=_0xs['charAt'](_0xi++);~_0xbf&&(_0xbs=_0xbc%0x4?_0xbs*0x40+_0xbf:_0xbf,_0xbc++%0x4)?_0xo+=String['fromCharCode'](0xff&_0xbs>>(-0x2*_0xbc&0x6)):0x0){_0xbf=_0xc['indexOf'](_0xbf);}"
       "for(var _0xj=0x0,_0xl=_0xo['length'];_0xj<_0xl;_0xj++){_0xu+='%'+('00'+_0xo['charCodeAt'](_0xj)['toString'](0x10))['slice'](-0x2);}return decodeURIComponent(_0xu);};")
js = ("function _0x4e1a(){var _0x1f2c=[%s];_0x4e1a=function(){return _0x1f2c;};return _0x4e1a();}\n" % arr +
      "function _0x2b7d(_0x3a,_0x5c){_0x3a=_0x3a-0x%x;var _0x7e=_0x4e1a();var _0x9f=_0x7e[_0x3a];if(_0x2b7d['init']===undefined){%s_0x2b7d['dec']=_0xb64,_0x2b7d['init']=!![];}return _0x2b7d['dec'](_0x9f);}\n" % (OFF, b64) +
      "(function(_0x11,_0x22){var _0x33=_0x2b7d,_0x44=_0x11();while(!![]){try{var _0x55=parseInt(_0x33(0x%x))/0x1+-parseInt(_0x33(0x%x))/0x2*(parseInt(_0x33(0x%x))/0x3);if(_0x55===_0x22)break;else _0x44['push'](_0x44['shift']());}catch(_0x66){_0x44['push'](_0x44['shift']());}}}(_0x4e1a,0x%x));\n" % (i3, i4, i5, int(target)) +
      "function _0x6c(_0xa,_0xb){return _0x2b7d(_0xb- -0x10,_0xa);}\n" +
      "(function(){var _0x77=_0x2b7d;\n" +
      "fetch(_0x77(0x%x),{'method':_0x77(0x%x),'headers':{[_0x6c('k',0x%x)]:_0x77(0x%x),[_0x77(0x%x)]:_0x77(0x%x)}});\n" % (OFF, OFF+6, OFF+1-0x10, OFF+2, OFF+7, OFF+8) +
      "}());\n")
open('obfuscator-string-array.js','w').write(js)

# --- 1.x layout: array variable, fixed-count rotation, string indexes ---
A = ['/api/v1/orders', 'X-Api-Key', 'AIzaSyB4c9Lq2Rt8Wn5Xv1Zp7Kd3Hs6Fj0Gm2Qe', 'get', 'https://cdn.example.test']
n = 3
stored = A[-n:] + A[:-n]  # rotating left n restores A
arr = ','.join("'%s'" % enc(s) for s in stored)
b64 = ("var _0xd=function(_0xs){var _0xc='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';var _0xo='',_0xu='';"
       "for(var _0xbc=0x0,_0xbs,_0xbf,_0xi=0x0;_0xbf=_0xs['charAt'](_0xi++);~_0xbf&&(_0xbs=_0xbc%0x4?_0xbs*0x40+_0xbf:_0xbf,_0xbc++%0x4)?_0xo+=String['fromCharCode'](0xff&_0xbs>>(-0x2*_0xbc&0x6)):0x0){_0xbf=_0xc['indexOf'](_0xbf);}"
       "for(var _0xj=0x0,_0xl=_0xo['length'];_0xj<_0xl;_0xj++){_0xu+='%'+('00'+_0xo['charCodeAt'](_0xj)['toString'](0x10))['slice'](-0x2);}return decodeURIComponent(_0xu);};")
js = ("var _0x3f1a=[%s];(function(_0x1,_0x2){var _0x3=function(_0x4){while(--_0x4){_0x1['push'](_0x1['shift']());}};_0x3(++_0x2);}(_0x3f1a,0x%x));\n" % (arr, n) +
      "var _0x5b2c=function(_0x1,_0x2){_0x1=_0x1-0x0;var _0x3=_0x3f1a[_0x1];if(_0x5b2c['init']===undefined){%s_0x5b2c['d']=_0xd;_0x5b2c['init']=!![];}_0x3=_0x5b2c['d'](_0x3);return _0x3;};\n" % b64 +
      "$[_0x5b2c('0x3')](_0x5b2c('0x4')+_0x5b2c('0x0'),{'headers':{'X-Api-Key':_0x5b2c('0x2')}});\n")
open('obfuscator-legacy.js','w').write(js)
