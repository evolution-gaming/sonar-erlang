-module(missing_format_status).
-behaviour(gen_server).
-export([init/1]).

-record(state, {user, api_key :: binary(), conn}).
-record(stats, {count = 0, bytes = 0}).
-record(conf, {name, password = <<>>}).

init(_) ->
    {ok, #state{}}.
