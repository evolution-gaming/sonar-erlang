%% Header file: no -module attribute, function as the very first form
count(0) -> 0;
count(N) -> 1 + count(N - 1).

-ifdef(TEST).
helper(X) -> X.
-endif.

-if(?OTP_RELEASE >= 27).
-define(NEW_API, true).
-elif(?OTP_RELEASE >= 25).
-define(OLD_API, true).
-endif.

-record(state, {timeout = 15_000, opts = #{a => 1}}).