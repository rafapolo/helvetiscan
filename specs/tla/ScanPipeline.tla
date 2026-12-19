---------------------------- MODULE ScanPipeline ----------------------------
(* Pipeline comum a todos os estágios de scan (http, dns, tls, ports, subdomains, smtp-check):
   leitor -> canal -> dispatcher -> tarefas -> canal -> escritor SQLite -> código de saída ->
   marcador .done do monthly.sh.  Cada constante booleana liga a correção de um bug. *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Domains, MaxInflight, BatchSize,
    Hangs,             \* domínios cuja tarefa pode nunca terminar sozinha
    AllowCancel, AllowCrash,
    TaskCap,           \* toda tarefa tem teto de relógio
    CancelEverywhere,  \* todo await do dispatcher observa o cancelamento
    CancelReport,      \* quem denuncia a interrupção: "never" | "dispatcher" | "both"
    AtomicFlush        \* marcador e linhas dependentes na mesma transação

VARIABLES src, chan, rpc, buf, dpc, final, run, hung, out, wbuf, half,
          marked, deps, cancel, dcancel, exit, stageDone
vars == <<src, chan, rpc, buf, dpc, final, run, hung, out, wbuf, half,
          marked, deps, cancel, dcancel, exit, stageDone>>

Live == exit = "running"

Init ==
    /\ src = Domains /\ chan = {} /\ rpc = "run"
    /\ buf = {} /\ dpc = "recv" /\ final = FALSE
    /\ run = {} /\ hung = {} /\ out = {} /\ wbuf = {} /\ half = {}
    /\ marked = {} /\ deps = {}
    /\ cancel = FALSE /\ dcancel = FALSE /\ exit = "running" /\ stageDone = FALSE

Cancel == /\ Live /\ AllowCancel /\ ~cancel /\ cancel' = TRUE
          /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, out, wbuf, half,
                         marked, deps, dcancel, exit, stageDone>>

(* ---- leitor ---- *)
ReaderSend == /\ Live /\ rpc = "run" /\ chan = {} /\ dpc # "closed"
              /\ \E d \in src : src' = src \ {d} /\ chan' = {d}
              /\ UNCHANGED <<rpc, buf, dpc, final, run, hung, out, wbuf, half,
                             marked, deps, cancel, dcancel, exit, stageDone>>
ReaderEnd == /\ Live /\ rpc = "run"
             /\ \/ src = {} /\ rpc' = "all"
                \/ (cancel \/ dpc = "closed") /\ src # {} /\ rpc' = "cut"
             /\ UNCHANGED <<src, chan, buf, dpc, final, run, hung, out, wbuf, half,
                            marked, deps, cancel, dcancel, exit, stageDone>>

(* ---- dispatcher ---- *)
Recv == /\ Live /\ dpc = "recv" /\ chan # {}
        /\ buf' = buf \cup chan /\ chan' = {}
        /\ dpc' = IF Cardinality(buf') >= BatchSize THEN "spawn" ELSE "recv"
        /\ UNCHANGED <<src, rpc, final, run, hung, out, wbuf, half,
                       marked, deps, cancel, dcancel, exit, stageDone>>
\* O canal fechou. Pode acontecer DEPOIS de um cancelamento que o select! ainda não viu.
RecvNone == /\ Live /\ dpc = "recv" /\ chan = {} /\ rpc # "run"
            /\ final' = TRUE /\ dpc' = "spawn"
            /\ UNCHANGED <<src, chan, rpc, buf, run, hung, out, wbuf, half,
                           marked, deps, cancel, dcancel, exit, stageDone>>
Spawn == /\ Live /\ dpc = "spawn" /\ Cardinality(run \cup hung) < MaxInflight
         /\ \E d \in buf : buf' = buf \ {d} /\ run' = run \cup {d}
         /\ UNCHANGED <<src, chan, rpc, dpc, final, hung, out, wbuf, half,
                        marked, deps, cancel, dcancel, exit, stageDone>>
SpawnEnd == /\ Live /\ dpc = "spawn" /\ buf = {}
            /\ dpc' = IF final THEN "drain" ELSE "recv"
            /\ UNCHANGED <<src, chan, rpc, buf, final, run, hung, out, wbuf, half,
                           marked, deps, cancel, dcancel, exit, stageDone>>
DrainEnd == /\ Live /\ dpc = "drain" /\ run \cup hung = {} /\ dpc' = "closed"
            /\ UNCHANGED <<src, chan, rpc, buf, final, run, hung, out, wbuf, half,
                           marked, deps, cancel, dcancel, exit, stageDone>>
SeeCancel == /\ Live /\ cancel
             /\ dpc \in (IF CancelEverywhere THEN {"recv", "spawn", "drain"} ELSE {"recv"})
             /\ dcancel' = TRUE /\ dpc' = "closed"
             /\ run' = {} /\ hung' = {} /\ buf' = {} /\ chan' = {}   \* JoinSet dropado aborta
             /\ UNCHANGED <<src, rpc, final, out, wbuf, half,
                            marked, deps, cancel, exit, stageDone>>

(* ---- tarefas ---- *)
Finish == /\ Live /\ out = {}
          /\ \E d \in run : run' = run \ {d} /\ out' = {d}
          /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, hung, wbuf, half,
                         marked, deps, cancel, dcancel, exit, stageDone>>
Hang == /\ Live
        /\ \E d \in run \cap Hangs : run' = run \ {d} /\ hung' = hung \cup {d}
        /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, out, wbuf, half,
                       marked, deps, cancel, dcancel, exit, stageDone>>
Timeout == /\ Live /\ TaskCap /\ out = {}
           /\ \E d \in hung : hung' = hung \ {d} /\ out' = {d}
           /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, wbuf, half,
                          marked, deps, cancel, dcancel, exit, stageDone>>

(* ---- escritor ---- *)
WriterRecv == /\ Live /\ half = {} /\ out # {} /\ Cardinality(wbuf) < BatchSize
              /\ wbuf' = wbuf \cup out /\ out' = {}
              /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, half,
                             marked, deps, cancel, dcancel, exit, stageDone>>
Closed == dpc = "closed" /\ out = {}
Flush == /\ Live /\ half = {} /\ wbuf # {}
         /\ Cardinality(wbuf) >= BatchSize \/ Closed
         /\ marked' = marked \cup wbuf /\ wbuf' = {}
         /\ IF AtomicFlush THEN deps' = deps \cup wbuf /\ half' = {}
                           ELSE deps' = deps /\ half' = wbuf
         /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, out,
                        cancel, dcancel, exit, stageDone>>
FlushDeps == /\ Live /\ half # {} /\ deps' = deps \cup half /\ half' = {}
             /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, out, wbuf,
                            marked, cancel, dcancel, exit, stageDone>>

Interrupted == CASE CancelReport = "never"      -> FALSE
                 [] CancelReport = "dispatcher" -> dcancel
                 [] OTHER                       -> dcancel \/ rpc = "cut"
Exit == /\ Live /\ Closed /\ wbuf = {} /\ half = {} /\ rpc # "run"
        /\ exit' = IF Interrupted THEN "err" ELSE "ok"
        /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, out, wbuf, half,
                       marked, deps, cancel, dcancel, stageDone>>
Crash == /\ Live /\ AllowCrash /\ exit' = "crash"
         /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, out, wbuf, half,
                        marked, deps, cancel, dcancel, stageDone>>
MarkStage == /\ exit = "ok" /\ ~stageDone /\ stageDone' = TRUE
             /\ UNCHANGED <<src, chan, rpc, buf, dpc, final, run, hung, out, wbuf, half,
                            marked, deps, cancel, dcancel, exit>>
Done == exit # "running" /\ (exit = "ok" => stageDone) /\ UNCHANGED vars

Next == \/ Cancel \/ ReaderSend \/ ReaderEnd \/ Recv \/ RecvNone \/ Spawn \/ SpawnEnd
        \/ DrainEnd \/ SeeCancel \/ Finish \/ Hang \/ Timeout \/ WriterRecv \/ Flush
        \/ FlushDeps \/ Exit \/ Crash \/ MarkStage \/ Done

Fairness ==
    /\ WF_vars(ReaderSend) /\ WF_vars(ReaderEnd) /\ WF_vars(Recv) /\ WF_vars(RecvNone)
    /\ WF_vars(Spawn) /\ WF_vars(SpawnEnd) /\ WF_vars(DrainEnd) /\ WF_vars(SeeCancel)
    /\ WF_vars(Finish) /\ WF_vars(Timeout) /\ WF_vars(WriterRecv) /\ WF_vars(Flush)
    /\ WF_vars(FlushDeps) /\ WF_vars(Exit) /\ WF_vars(MarkStage)
Spec == Init /\ [][Next]_vars /\ Fairness

(* ---- propriedades ---- *)
InflightBound  == Cardinality(run \cup hung) <= MaxInflight
MarkedIsReal   == marked \cap (src \cup chan \cup buf \cup run \cup hung \cup out \cup wbuf) = {}
StageDoneSound == stageDone => marked = Domains
CrashSafe      == exit # "running" => marked \subseteq deps
Terminates     == <>(exit # "running")
CancelStops    == cancel ~> (exit # "running")
=============================================================================
