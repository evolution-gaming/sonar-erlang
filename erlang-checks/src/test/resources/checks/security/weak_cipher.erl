-module(weak_cipher).
-export([f/3]).

f(K, IV, D) ->
    crypto:crypto_one_time(des_ede3_cbc, K, IV, D, true),
    crypto:crypto_init(rc4, K, true),
    crypto:crypto_one_time(aes_128_ecb, K, D, true),
    crypto:crypto_one_time(aes_256_cbc, K, IV, D, true),
    crypto:crypto_one_time_aead(aes_256_gcm, K, IV, D, <<>>, true).