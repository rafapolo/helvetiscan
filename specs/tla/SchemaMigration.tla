--------------------------- MODULE SchemaMigration ---------------------------
(* ensure_schema por vários processos no mesmo banco (monthly.sh concorrente): "a coluna A
   existe? senão ADD A; ADD B", com queda possível entre os dois ALTERs. *)
EXTENDS FiniteSets
CONSTANTS Procs, OneTx      \* tudo dentro de uma transação com trava de escrita
VARIABLES pc, cols, staged, lock
vars == <<pc, cols, staged, lock>>
None == "none"
Init == pc = [p \in Procs |-> "check"] /\ cols = {} /\ staged = {} /\ lock = None
Set(p, s) == pc' = [pc EXCEPT ![p] = s]
Check(p) == /\ pc[p] = "check" /\ (OneTx => lock = None)
            /\ IF "A" \in cols THEN Set(p, "done") /\ UNCHANGED lock
               ELSE Set(p, "addA") /\ lock' = IF OneTx THEN p ELSE lock
            /\ UNCHANGED <<cols, staged>>
Add(p, c, here, next) ==
    /\ pc[p] = here
    /\ IF c \in cols \cup staged THEN Set(p, "error") /\ UNCHANGED <<cols, staged>>
       ELSE /\ Set(p, next)
            /\ IF OneTx THEN staged' = staged \cup {c} /\ UNCHANGED cols
                        ELSE cols' = cols \cup {c} /\ UNCHANGED staged
    /\ UNCHANGED lock
Commit(p) == /\ pc[p] = "commit" /\ Set(p, "done")
             /\ cols' = cols \cup staged /\ staged' = {}
             /\ lock' = IF lock = p THEN None ELSE lock
Crash(p) == /\ pc[p] \in {"addA", "addB", "commit"} /\ Set(p, "crashed")
            /\ staged' = (IF lock = p THEN {} ELSE staged)
            /\ lock' = (IF lock = p THEN None ELSE lock) /\ UNCHANGED cols
Next == \/ \E p \in Procs : \/ Check(p) \/ Add(p, "A", "addA", "addB")
                            \/ Add(p, "B", "addB", "commit") \/ Commit(p) \/ Crash(p)
        \/ (\A p \in Procs : pc[p] \in {"done", "crashed", "error"}) /\ UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoDuplicateColumn == \A p \in Procs : pc[p] # "error"
\* Quem confiou na checagem ("A existe, nada a fazer") precisa ter as duas colunas.
NeverHalfMigrated == (\A p \in Procs : pc[p] \in {"done", "crashed"})
                       /\ (\E p \in Procs : pc[p] = "done") => {"A", "B"} \subseteq cols
=============================================================================
