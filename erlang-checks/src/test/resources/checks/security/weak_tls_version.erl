-module(weak_tls_version).
-export([f/2]).

f(H, Supported) ->
    ssl:connect(H, 443, [{versions, ['tlsv1.2', 'tlsv1.1']}]),
    ssl:connect(H, 443, [{versions, ['tlsv1.3', 'tlsv1.2']}]),
    ssl:listen(443, [{versions, [tlsv1]}]),
    ssl:connect(H, 443, [{versions, Supported -- [tlsv1, 'tlsv1.1']}]),
    ssl:connect(H, 443, [{versions, lists:delete(tlsv1, Supported)}]),
    ssl:connect(H, 443, [{versions, [V || V <- Supported, V =/= tlsv1]}]),
    ssl:connect(H, 443, [{versions, [sslv3 | Supported]}]).