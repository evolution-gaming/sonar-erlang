-module(insecure_random).
-export([f/0]).

f() ->
    random:uniform(),
    rand:uniform(10),
    rand:bytes(16),
    rand:normal(),
    rand:seed(exsss),
    rand:uniform_s(10, crypto:rand_seed_s()),
    crypto:strong_rand_bytes(16).