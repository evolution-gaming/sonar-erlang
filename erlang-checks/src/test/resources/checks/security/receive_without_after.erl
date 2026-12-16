-module(receive_without_after).
-export([f/1]).

f(Pid) ->
    receive {Pid, Reply} -> Reply end,
    receive {Pid, ok} -> ok after 5000 -> timeout end,
    receive after 100 -> ok end,
    try receive done -> ok end after ok end,
    receive {Pid, ok} -> ok after infinity -> ok end.