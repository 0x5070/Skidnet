# skidnet

### Network Scanning & Security Auditing Tool

**skidnet** is a network scanning and security auditing utility written in Go, designed to assist with network service discovery, port enumeration, and authorized authentication security assessments.

The project aims to provide a lightweight and extensible environment for security research, network administration, and controlled penetration testing.

**Project:** skidnet  
**Language:** Go  
**Category:** Network Security / Security Auditing  
**License:** MIT (if applicable)

---

## Características / Features

### Español

- **Escaneo de puertos:** Identificación de puertos TCP accesibles en los objetivos autorizados.
- **Enumeración de servicios:** Recopilación de información sobre los servicios de red detectados.
- **Auditoría de seguridad:** Evaluación de configuraciones y mecanismos de autenticación en entornos controlados.
- **Implementación en Go:** Código compilado como binario independiente, con dependencias gestionadas mediante Go Modules.
- **Diseño ligero:** Orientado a ofrecer una herramienta sencilla de utilizar y ampliar.
- **Uso multiplataforma:** Posibilidad de compilar para diferentes sistemas operativos y arquitecturas compatibles con Go.

### English

- **Port Scanning:** Identification of accessible TCP ports on authorized targets.
- **Service Enumeration:** Collection of information about detected network services.
- **Security Auditing:** Assessment of authentication mechanisms and configurations in controlled environments.
- **Go Implementation:** Compiled executable with dependency management through Go Modules.
- **Lightweight Architecture:** Designed to be straightforward to operate and extend.
- **Cross-Platform Support:** Can be compiled for different operating systems and architectures supported by Go.

---

## Instalación / Installation

### Requisitos / Requirements

- Go 1.21 or newer (adjust according to the actual project requirements).
- Git.
- Network connectivity to authorized testing environments.

### Compilación / Build

Clone the repository:

```bash
git clone <REPOSITORY_URL>
cd skidnet
```

Download dependencies:

```bash
go mod tidy
```

Compile the project:

```bash
go build -o skidnet .
```

Run the executable:

```bash
./skidnet
```

### Compilación multiplataforma / Cross-Compilation

Linux AMD64:

```bash
GOOS=linux GOARCH=amd64 go build -o skidnet .
```

Linux ARM64:

```bash
GOOS=linux GOARCH=arm64 go build -o skidnet .
```

Windows AMD64:

```bash
GOOS=windows GOARCH=amd64 go build -o skidnet.exe .
```

---

## Sintaxis / Usage

The following examples illustrate the documentation format. Actual flags and arguments depend on the options implemented by the current version of skidnet.

```text
skidnet [OPTIONS] <TARGET>
```

### Ejemplos / Examples

Display available options:

```bash
./skidnet --help
```

Display version information (if supported):

```bash
./skidnet --version
```

Run a scan against an authorized laboratory host using the options documented by the application:

```bash
./skidnet <DOCUMENTED_OPTIONS> <LAB_TARGET>
```

**Note:** Replace the placeholders with the actual arguments supported by your installed version.

---

## Uso responsable / Responsible Use

skidnet is intended for legitimate network administration, educational research, and authorized security assessments.

Users should only operate the software against systems for which they own the infrastructure or have explicit permission to perform security testing.

---

## Disclaimer / Aviso Legal

### Español

Este proyecto se proporciona exclusivamente con fines educativos, de investigación y auditoría de seguridad autorizada.

El autor no promueve ni respalda el acceso no autorizado a sistemas informáticos, redes o servicios de terceros.

El usuario es el único responsable del uso que haga del software y de garantizar que sus actividades cumplen con la legislación aplicable.

Queda expresamente desaconsejado utilizar esta herramienta contra infraestructuras ajenas sin autorización previa y verificable.

El autor no asume responsabilidad alguna por daños, pérdidas, interrupciones de servicio, accesos no autorizados o consecuencias legales derivadas del uso indebido de este proyecto.

La distribución de este software no concede autorización para realizar pruebas de seguridad sobre sistemas de terceros.

### English

This project is provided exclusively for educational purposes, security research, and authorized security auditing.

The author does not promote or endorse unauthorized access to third-party computer systems, networks, or services.

Users are solely responsible for their use of this software and for ensuring that their activities comply with all applicable laws and regulations.

Using this tool against infrastructure without prior and verifiable authorization is strongly discouraged.

The author assumes no liability for damages, losses, service disruptions, unauthorized access, or legal consequences resulting from misuse of this project.

Distribution of this software does not grant permission to conduct security testing against third-party systems.

---

## Contributing / Contribuciones

Contributions, bug reports, and suggestions are welcome.

Before submitting changes, please ensure that:

- Code follows standard Go conventions.
- Changes are properly tested.
- Documentation is updated when necessary.
- Contributions do not introduce unauthorized or harmful functionality.

---

## License / Licencia

**MIT License**

This project is distributed under the MIT License.

Este proyecto se distribuye bajo los términos de la licencia MIT.

See the [LICENSE](LICENSE) file for the complete license text.

---

**skidnet — Network Discovery & Security Auditing**
