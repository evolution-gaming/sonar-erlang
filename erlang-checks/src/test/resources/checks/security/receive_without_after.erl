-module(receive_without_after).
-export([f/2]).
-define(TIMEOUT, 5000).

f(Pid, Timeout) ->
    receive {Pid, Reply} -> Reply end,
    receive {Pid, ok} -> ok after 5000 -> timeout end,
    receive after 100 -> ok end,
    try receive done -> ok end after ok end,
    receive {Pid, ok} -> ok after infinity -> ok end,
    receive {Pid, ok} -> ok after 0 -> ok end,
    receive {Pid, ok} -> ok after Timeout -> ok end,
    receive {Pid, ok} -> ok after ?TIMEOUT -> ok end,
    receive {Pid, ok} -> ok after (infinity) -> ok end,
    receive after infinity -> ok end,
    receive {Pid, a} -> receive {Pid, b} -> ok end after 10 -> ok end.
