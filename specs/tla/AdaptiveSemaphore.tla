-------------------------- MODULE AdaptiveSemaphore --------------------------
(* AdaptiveSemaphore (src/shared.rs) com o estágio saturado: há sempre alguém na fila, então uma
   permissão liberada passa direto ao próximo e nunca fica disponível para forget_permits. *)
EXTENDS Naturals
CONSTANTS Floor, Ceiling, UseDebt   \* permissões em uso viram dívida, quitada na liberação
VARIABLES cur, held, avail, debt, hot
vars == <<cur, held, avail, debt, hot>>
Min(a, b) == IF a < b THEN a ELSE b

Init == cur = Floor /\ held = 0 /\ avail = Floor /\ debt = 0 /\ hot = FALSE
Heat == ~hot /\ hot' = TRUE /\ UNCHANGED <<cur, held, avail, debt>>
Acquire == avail > 0 /\ avail' = avail - 1 /\ held' = held + 1 /\ UNCHANGED <<cur, debt, hot>>
Release == /\ held > 0
           /\ IF debt > 0 THEN debt' = debt - 1 /\ held' = held - 1
                          ELSE UNCHANGED <<debt, held>>      \* vai direto para quem espera
           /\ UNCHANGED <<cur, avail, hot>>
Grow == /\ ~hot /\ cur < Ceiling /\ cur' = cur + 1
        /\ IF debt > 0 THEN debt' = debt - 1 /\ avail' = avail
                       ELSE debt' = debt /\ avail' = avail + 1
        /\ UNCHANGED <<held, hot>>
Shrink == /\ hot /\ cur > Floor
          /\ LET free == Min(avail, 1) IN
             /\ avail' = avail - free
             /\ IF UseDebt THEN debt' = debt + (1 - free) /\ cur' = cur - 1
                           ELSE debt' = debt /\ cur' = cur - free
          /\ UNCHANGED <<held, hot>>
Next == Heat \/ Acquire \/ Release \/ Grow \/ Shrink \/ UNCHANGED vars
Spec == /\ Init /\ [][Next]_vars /\ WF_vars(Acquire) /\ WF_vars(Release) /\ WF_vars(Shrink)

Conserved == held + avail = cur + debt
Bounds    == cur \in Floor..Ceiling /\ held <= Ceiling
BacksOff  == hot ~> (held <= Floor)
=============================================================================
