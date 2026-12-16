-module(public_named_ets_table).
-export([f/3]).

f(Opts, Rest, Extra) ->
    ets:new(cache, [set, public, named_table]),
    ets:new(cache2, [named_table, public, {read_concurrency, true}]),
    ets:new(cache3, [set, protected, named_table]),
    ets:new(cache4, [public]),
    ets:new(cache5, Opts),
    ets:new(cache6, [public, named_table, protected]),
    ets:new(cache7, [protected, named_table, public]),
    ets:new(cache8, ['public', named_table]),
    ets:new(cache9, [named_table]),
    ets:new(cache10, [public, named_table | Rest]),
    ets:new(cache11, [public, named_table, private]),
    ets:new(cache12, [public, named_table, Extra]),
    ets:new(cache13, [Extra, public, named_table]),
    New = fun ets:new/2,
    New(cache14, Opts).
