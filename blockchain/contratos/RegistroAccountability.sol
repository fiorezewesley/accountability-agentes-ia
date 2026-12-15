// SPDX-License-Identifier: MIT
pragma solidity 0.8.38;

/// @title Registro de accountability para acoes delegadas entre agentes de organizacoes distintas
/// @notice Implementa o modelo da Secao 4 do artigo:
///   - delegacao encadeada D_i com atenuacao (E_i subconjunto de E_{i-1}, vigencia aninhada);
///   - registro bilateral: quem pede registra a intencao, quem executa registra o resultado;
///   - revogacao em cascata, decidida pela ordem das transacoes no ledger.
/// So entram resumos (bytes32) e identificadores; nenhum conteudo das credenciais ou das acoes.
/// O escopo e um mapa de bits de 256 posicoes sobre o vocabulario de capacidades do consorcio.
contract RegistroAccountability {
    uint8 public constant PROFUNDIDADE_MAXIMA = 8;

    address public immutable governanca;

    struct Delegacao {
        bytes32 emissor;      // resumo do DID do emissor
        bytes32 sujeito;      // resumo do DID do sujeito
        bytes32 pai;          // resumo da credencial anterior (0 na raiz)
        uint256 escopo;       // mapa de bits de capacidades
        uint64 inicio;        // vigencia (segundos Unix)
        uint64 fim;
        uint64 revogadaNoBloco; // 0 = ativa
        uint8 profundidade;   // 1 na raiz
    }

    struct Intencao {
        bytes32 delegacao;    // credencial folha usada
        bytes32 orgExecutora; // organizacao que deve registrar o resultado
        uint64 bloco;
        uint8 capacidade;
        uint8 estado;         // 0 inexistente, 1 aberta, 2 concluida
    }

    mapping(address => bytes32) public orgDaConta;
    mapping(bytes32 => bytes32) public orgDoAgente;
    mapping(bytes32 => Delegacao) private delegacoes;
    mapping(bytes32 => Intencao) private intencoes;

    event OrganizacaoRegistrada(bytes32 indexed org, address conta);
    event AgenteRegistrado(bytes32 indexed agente, bytes32 indexed org);
    event Delegada(bytes32 indexed credencial, bytes32 indexed pai, bytes32 emissor, bytes32 sujeito,
                   uint256 escopo, uint8 profundidade);
    event IntencaoRegistrada(bytes32 indexed nu, bytes32 indexed delegacao, uint8 capacidade,
                             bytes32 hReq, bytes32 indexed orgExecutora);
    event ResultadoRegistrado(bytes32 indexed nu, bytes32 hRes, bytes32 indexed orgExecutora);
    event Revogada(bytes32 indexed credencial, bytes32 indexed org);

    constructor() {
        governanca = msg.sender;
    }

    // ------------------------------------------------------------ governanca
    function registrarOrganizacao(bytes32 org, address conta) external {
        require(msg.sender == governanca, "governanca: nao autorizado");
        require(org != bytes32(0) && orgDaConta[conta] == bytes32(0), "governanca: org ou conta invalida");
        orgDaConta[conta] = org;
        emit OrganizacaoRegistrada(org, conta);
    }

    function registrarAgente(bytes32 agente) external {
        bytes32 org = orgDaConta[msg.sender];
        require(org != bytes32(0), "A4: conta sem organizacao");
        require(orgDoAgente[agente] == bytes32(0), "A4: agente ja registrado");
        orgDoAgente[agente] = org;
        emit AgenteRegistrado(agente, org);
    }

    // ------------------------------------------------------------ delegacao
    function registrarDelegacao(bytes32 h, bytes32 emissor, bytes32 sujeito, bytes32 pai, uint256 escopo,
                                uint64 inicio, uint64 fim) external {
        bytes32 org = orgDaConta[msg.sender];
        require(org != bytes32(0) && orgDoAgente[emissor] == org, "A4: emissor nao pertence a organizacao");
        require(orgDoAgente[sujeito] != bytes32(0), "A4: sujeito nao registrado");
        require(h != bytes32(0) && delegacoes[h].profundidade == 0, "A5: credencial ja registrada");
        require(escopo != 0 && inicio < fim, "credencial malformada");
        uint8 prof = 1;
        if (pai != bytes32(0)) {
            Delegacao storage p = delegacoes[pai];
            require(p.profundidade != 0, "A1: pai inexistente");
            require(p.sujeito == emissor, "A1: emissor nao e o sujeito do pai");
            require(escopo & ~p.escopo == 0, "A1: escopo excede o do pai");
            require(inicio >= p.inicio && fim <= p.fim, "A1: vigencia excede a do pai");
            require(p.profundidade < PROFUNDIDADE_MAXIMA, "A1: profundidade maxima");
            _exigirCadeiaValida(pai);
            prof = p.profundidade + 1;
        }
        delegacoes[h] = Delegacao(emissor, sujeito, pai, escopo, inicio, fim, 0, prof);
        emit Delegada(h, pai, emissor, sujeito, escopo, prof);
    }

    function revogar(bytes32 h) external {
        Delegacao storage d = delegacoes[h];
        require(d.profundidade != 0, "credencial inexistente");
        require(orgDaConta[msg.sender] == orgDoAgente[d.emissor] && orgDaConta[msg.sender] != bytes32(0),
                "A4: so a organizacao emissora revoga");
        require(d.revogadaNoBloco == 0, "credencial ja revogada");
        d.revogadaNoBloco = uint64(block.number);
        emit Revogada(h, orgDaConta[msg.sender]);
    }

    // ------------------------------------------------------ registro bilateral
    function registrarIntencao(bytes32 nu, bytes32 delegacao, uint8 capacidade, bytes32 hReq,
                               bytes32 orgExecutora) external {
        Delegacao storage d = delegacoes[delegacao];
        require(d.profundidade != 0, "credencial inexistente");
        require(orgDaConta[msg.sender] == orgDoAgente[d.sujeito] && orgDaConta[msg.sender] != bytes32(0),
                "A4: intencao fora da organizacao do sujeito");
        require(intencoes[nu].estado == 0, "A5: identificador de acao ja usado");
        require((d.escopo >> capacidade) & 1 == 1, "A1: capacidade fora do escopo");
        require(orgExecutora != bytes32(0), "organizacao executora invalida");
        _exigirCadeiaValida(delegacao);
        intencoes[nu] = Intencao(delegacao, orgExecutora, uint64(block.number), capacidade, 1);
        emit IntencaoRegistrada(nu, delegacao, capacidade, hReq, orgExecutora);
    }

    function registrarResultado(bytes32 nu, bytes32 hRes) external {
        Intencao storage i = intencoes[nu];
        require(i.estado == 1, "intencao inexistente ou concluida");
        require(orgDaConta[msg.sender] == i.orgExecutora, "A4: resultado fora da organizacao executora");
        i.estado = 2;
        emit ResultadoRegistrado(nu, hRes, i.orgExecutora);
    }

    // ---------------------------------------------------------------- leitura
    /// @return codigo 0 valida; 1 inexistente; 2 revogada; 3 fora da vigencia
    function cadeiaValida(bytes32 h) public view returns (uint8 codigo, bytes32 elo) {
        bytes32 x = h;
        while (x != bytes32(0)) {
            Delegacao storage d = delegacoes[x];
            if (d.profundidade == 0) return (1, x);
            if (d.revogadaNoBloco != 0) return (2, x);
            if (block.timestamp < d.inicio || block.timestamp > d.fim) return (3, x);
            x = d.pai;
        }
        return (0, bytes32(0));
    }

    function consultarDelegacao(bytes32 h) external view returns (Delegacao memory) {
        return delegacoes[h];
    }

    function consultarIntencao(bytes32 nu) external view returns (Intencao memory) {
        return intencoes[nu];
    }

    function _exigirCadeiaValida(bytes32 h) private view {
        (uint8 c, ) = cadeiaValida(h);
        require(c != 1, "A1: cadeia com elo inexistente");
        require(c != 2, "A2: cadeia revogada");
        require(c != 3, "A2: cadeia fora da vigencia");
    }
}
