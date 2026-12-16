-module(missing_format_status_ok).
-behaviour(gen_server).
-export([init/1, format_status/1]).

-record(state, {api_key}).

init(_) ->
    {ok, #state{}}.

format_status(Status) ->
    Status.