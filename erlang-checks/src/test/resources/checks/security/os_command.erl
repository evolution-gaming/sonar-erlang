-module(os_command).
-export([f/1]).

f(Host) ->
    os:cmd("ping -c 1 " ++ Host),
    os:cmd("uptime"),
    open_port({spawn, "ls " ++ Host}, []),
    open_port({spawn, "ls"}, []),
    open_port({spawn_executable, "/bin/ls"}, [{args, [Host]}]).