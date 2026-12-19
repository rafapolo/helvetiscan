---------------------------- MODULE SnapshotSwap ----------------------------
(* Troca do diretório month=YYYY-MM ao refazer um snapshot, com queda em qualquer passo. *)
CONSTANT MoveAside    \* o antigo é renomeado, e só apagado depois que o novo está no lugar
VARIABLES final, aside, pc
vars == <<final, aside, pc>>
Init == final = "old" /\ aside = "none" /\ pc = "start"
Retire == /\ pc = "start" /\ final' = "none" /\ pc' = "swap"
          /\ aside' = IF MoveAside THEN "old" ELSE "none"
Install == pc = "swap" /\ final' = "new" /\ pc' = "clean" /\ UNCHANGED aside
Clean == pc = "clean" /\ aside' = "none" /\ pc' = "done" /\ UNCHANGED final
Crash == pc \notin {"done", "crashed"} /\ pc' = "crashed" /\ UNCHANGED <<final, aside>>
Next == Retire \/ Install \/ Clean \/ Crash \/ (pc \in {"done", "crashed"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
NeverLost == final # "none" \/ aside # "none"
=============================================================================
