-module(weak_hash).
-export([f/1]).

f(D) ->
    erlang:md5(D),
    crypto:hash(md5, D),
    crypto:hash(sha, D),
    crypto:hash_init(md4),
    crypto:hash(sha256, D),
    crypto:hash(ripemd160, D),
    crypto:mac(hmac, sha256, D, D).