-module(insecure_random).
-export([f/0]).

f() ->
    random:uniform(),
    rand:uniform(10),
    rand:bytes(16),
    rand:normal(),
    rand:seed(exsss),
    rand:uniform_s(10, crypto:rand_seed_s()),
    random:seed(1, 2, 3),
    random:seed0(),
    crypto:strong_rand_bytes(16).