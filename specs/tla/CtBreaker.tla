----------------------------- MODULE CtBreaker -----------------------------
(* Disjuntor do crt.sh (CrtShPacer em src/subdomains.rs). O relógio é abstraído: CoolDown é o
   fim do cooldown e LeaseEnd o fim do prazo da sonda. *)
CONSTANTS Callers,
          ProbeAlwaysResolves,  \* sonda que falha ou é abortada devolve o disjuntor a Open
          IgnoreLateOk          \* um 200 atrasado, de antes do 429, não fecha o disjuntor
VARIABLES st, cooled, req, up
vars == <<st, cooled, req, up>>

Init == st = "Closed" /\ cooled = FALSE /\ req = [c \in Callers |-> "idle"] /\ up = FALSE

Recover == ~up /\ up' = TRUE /\ UNCHANGED <<st, cooled, req>>
\* O timeout HTTP (30s) é menor que o cooldown mínimo (60s): nada antigo sobrevive a ele.
CoolDown == /\ st = "Open" /\ ~cooled /\ \A c \in Callers : req[c] = "idle"
            /\ cooled' = TRUE /\ UNCHANGED <<st, req, up>>
Send(c) == /\ req[c] = "idle"
           /\ \/ st = "Closed" /\ req' = [req EXCEPT ![c] = "normal"] /\ UNCHANGED <<st, cooled>>
              \/ st = "Open" /\ cooled /\ req' = [req EXCEPT ![c] = "probe"]
                 /\ st' = "HalfOpen" /\ cooled' = FALSE
           /\ UNCHANGED up
Ok(c) == /\ req[c] # "idle" /\ req' = [req EXCEPT ![c] = "idle"]
         /\ IF IgnoreLateOk /\ st = "Open" THEN UNCHANGED <<st, cooled>>
                                           ELSE st' = "Closed" /\ cooled' = FALSE
         /\ UNCHANGED up
Limited(c) == /\ ~up /\ req[c] # "idle" /\ req' = [req EXCEPT ![c] = "idle"]
              /\ IF st = "Open" THEN UNCHANGED <<st, cooled>>
                                ELSE st' = "Open" /\ cooled' = FALSE
              /\ UNCHANGED up
\* Timeout, 5xx, ou a tarefa abortada pelo teto de relógio.
Failed(c) == /\ ~up /\ req[c] # "idle" /\ req' = [req EXCEPT ![c] = "idle"]
             /\ IF ProbeAlwaysResolves /\ st = "HalfOpen"
                THEN st' = "Open" /\ cooled' = FALSE
                ELSE UNCHANGED <<st, cooled>>
             /\ UNCHANGED up
Next == Recover \/ CoolDown \/ \E c \in Callers : Send(c) \/ Ok(c) \/ Limited(c) \/ Failed(c)
Spec == /\ Init /\ [][Next]_vars /\ WF_vars(Recover) /\ WF_vars(CoolDown)
        /\ \A c \in Callers : WF_vars(Send(c)) /\ WF_vars(Ok(c))

OneProbe == st = "HalfOpen" => \A c, d \in Callers : req[c] = "probe" /\ req[d] = "probe" => c = d
\* Depois que o crt.sh volta, as consultas CT também voltam.
Recovers == []<>(st = "Closed")
\* Open só sai por uma sonda, nunca direto para Closed.
OnlyProbeCloses == [][~(st = "Open" /\ st' = "Closed")]_vars
=============================================================================
