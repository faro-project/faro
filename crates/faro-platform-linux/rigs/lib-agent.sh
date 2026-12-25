# Sourced by a script inside rig.sh's session: runs the real agent against a
# stand-in service, both as the session's user. Build first, outside:
#   cargo build -p faro-agent --features dev
#   cargo build -p faro-platform-linux --example standin_service
# (any clippy or test run builds the agent again without `dev`), and hand
# over where: RIG_PASS=BUILT BUILT=$PWD/target/debug
#
#   start NAME ROUNDS [GROUP]   both; the service asks for ROUNDS captures,
#                               two seconds apart. The agent runs in GROUP
#                               (in-group's; default scope), pid $AGENT
#   act ...                     act.py
#   finish                      waits for the last round, stops the agent,
#                               and prints what both said
export STANDIN_DIR=$R/standin
act() { "$RIG_PYTHON" "$R/act.py" "$@" 2>&1 | grep -v 'dbind\|^$'; }
helpers() { pgrep -f 'faro-agent (portal-share|kwin-capture)|exe kwin-capture'; }
start() {
    RUN=$1
    STANDIN_ROUNDS=$2 "$BUILT/examples/standin_service" > "$R/log/$RUN.standin.log" 2>&1 &
    STANDIN=$!
    for _ in $(seq 50); do [ -S "$STANDIN_DIR/agent.sock" ] && break; sleep 0.1; done
    FARO_LOG=${FARO_LOG:-info} "$R/in-group" "${3:-scope}" "$BUILT/faro-agent" run \
        --socket "$STANDIN_DIR/agent.sock" --session logind:c1 --user "$USER" \
        --trust-same-uid-service > "$R/log/$RUN.agent.log" 2>&1 &
    AGENT=$!
}
finish() {
    wait "$STANDIN"
    kill -TERM "$AGENT"; wait "$AGENT"
    echo "agent exit $?; helpers left: $(helpers | wc -l)"
    grep '^standin:' "$R/log/$RUN.standin.log" | uniq -c
    sed 's/\x1b\[[0-9;]*m//g' "$R/log/$RUN.agent.log" | cut -c12-260
}
