# Selvage Tunnel

```mermaid
flowchart LR
    subgraph Clients["Clients"]
        V["Visitor / browser"]
        GC["Go client / CLI"]
        TS["TypeScript SDK"]
        PH["Peer host"]
        PJ["Peer join"]
        TARGET["Local target"]
    end

    subgraph Server["Selvage Tunnel server"]
        TLS["TLS entry<br/>PROXY + ClientHello / SNI"]
        API["API TLS<br/>HTTP + WebSocket"]
        RELAY["SNI relay<br/>bridge sessions"]
        SVC["service<br/>tunnel state"]
        STORE["store<br/>PostgreSQL"]
        JOBS["jobs / issuer<br/>ACME or local CA"]
        PEER["peer room<br/>signaling + relay"]
        MESH["cluster / mesh<br/>multi-machine"]
    end

    subgraph External["External"]
        PG[("PostgreSQL")]
        CA["ACME CA / DNS"]
    end

    V -->|"TLS ClientHello"| TLS
    TLS -->|"API domain"| API
    TLS -->|"tunnel SNI"| RELAY
    API <-->|"HTTP API / WSS"| GC
    API <-->|"HTTP API / WSS"| TS
    RELAY <-->|"bridge frames"| GC
    RELAY <-->|"bridge frames"| TS
    GC --> TARGET
    TS --> TARGET

    RELAY --> SVC
    SVC <--> STORE
    STORE <--> PG
    SVC --> JOBS
    JOBS --> CA

    API --> PEER
    PH <-->|"signaling / relay"| PEER
    PJ <-->|"signaling / relay"| PEER
    PH <-->|"ICE / QUIC"| PJ

    RELAY <--> MESH
```
