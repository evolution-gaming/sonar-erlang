-module(timing_unsafe_compare).
-export([f/5]).

f(Key, Data, Mac, Sig, Signal) ->
    A = crypto:mac(hmac, sha256, Key, Data) =:= Mac,
    B = Sig == compute(Key, Data),
    C = Mac =/= crypto:hash(sha256, Data),
    D = crypto:hash_equals(crypto:mac(hmac, sha256, Key, Data), Mac),
    E = Mac =:= undefined,
    F = Key =:= Data,
    G = Sig == <<>>,
    H = Signal =:= Data,
    I = Sig /= Data,
    MacSize = byte_size(Mac),
    J = MacSize =:= byte_size(Key),
    Hash = sha256,
    K = Hash =:= Data,
    L = byte_size(crypto:hash(sha256, Data)) =:= byte_size(Key),
    {A, B, C, D, E, F, G, H, I, J, K, L}.

compute(Key, Data) ->
    crypto:mac(hmac, sha256, Key, Data).