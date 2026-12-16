-module(weak_tls_version).
-export([f/1]).

f(H) ->
    ssl:connect(H, 443, [{versions, ['tlsv1.2', 'tlsv1.1']}]),
    ssl:connect(H, 443, [{versions, ['tlsv1.3', 'tlsv1.2']}]),
    ssl:listen(443, [{versions, [tlsv1]}]).