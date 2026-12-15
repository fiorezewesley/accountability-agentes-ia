// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// @title Registro de rastreabilidade minimo para credenciais SSI
/// @notice Guarda apenas o hash (SHA-256) da credencial, nunca o conteudo (LGPD: nada pessoal on-chain).
///         Cada credencial tem um ciclo de vida (Ativa -> Revogada) controlado por quem a ancorou,
///         e qualquer agente pode registrar eventos de rastreio (ex.: VERIFICADA), formando uma
///         trilha de auditoria imutavel de quem fez o que, e quando.
contract RegistroRastreabilidade {
    enum Estado { Inexistente, Ativa, Revogada }

    struct Registro {
        address emissor;     // conta Ethereum que ancorou
        bytes32 didEmissor;  // SHA-256 do did:key do emissor da credencial
        uint64 ancoradaEm;   // timestamp do bloco
        uint64 revogadaEm;
        Estado estado;
    }

    mapping(bytes32 => Registro) private registros;
    uint256 public totalAncoradas;
    uint256 public totalEventos;

    event CredencialAncorada(bytes32 indexed hashCredencial, address indexed emissor, bytes32 didEmissor, uint64 quando);
    event CredencialRevogada(bytes32 indexed hashCredencial, address indexed emissor, string motivo, uint64 quando);
    event EventoRastreio(bytes32 indexed hashCredencial, address indexed autor, string tipo, uint64 quando);

    function ancorar(bytes32 hashCredencial, bytes32 didEmissor) external {
        require(hashCredencial != bytes32(0), "hash vazio");
        require(registros[hashCredencial].estado == Estado.Inexistente, "credencial ja ancorada");
        registros[hashCredencial] = Registro(msg.sender, didEmissor, uint64(block.timestamp), 0, Estado.Ativa);
        totalAncoradas++;
        emit CredencialAncorada(hashCredencial, msg.sender, didEmissor, uint64(block.timestamp));
    }

    function revogar(bytes32 hashCredencial, string calldata motivo) external {
        Registro storage r = registros[hashCredencial];
        require(r.estado != Estado.Inexistente, "credencial nao ancorada");
        require(r.estado == Estado.Ativa, "credencial ja revogada");
        require(msg.sender == r.emissor, "somente o emissor pode revogar");
        r.estado = Estado.Revogada;
        r.revogadaEm = uint64(block.timestamp);
        emit CredencialRevogada(hashCredencial, msg.sender, motivo, uint64(block.timestamp));
    }

    function registrarEvento(bytes32 hashCredencial, string calldata tipo) external {
        require(registros[hashCredencial].estado != Estado.Inexistente, "credencial nao ancorada");
        totalEventos++;
        emit EventoRastreio(hashCredencial, msg.sender, tipo, uint64(block.timestamp));
    }

    function consultar(bytes32 hashCredencial)
        external
        view
        returns (Estado estado, address emissor, bytes32 didEmissor, uint64 ancoradaEm, uint64 revogadaEm)
    {
        Registro storage r = registros[hashCredencial];
        return (r.estado, r.emissor, r.didEmissor, r.ancoradaEm, r.revogadaEm);
    }
}
