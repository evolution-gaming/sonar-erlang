-module(ssh_daemon).
-export([f/0]).

f() ->
    ssh:daemon(2222),
    ssh:daemon(2222, []),
    ssh:daemon(any, 2222, []),
    ssh:connect("host", 22, []).