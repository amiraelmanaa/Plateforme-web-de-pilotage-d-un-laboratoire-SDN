
import socket
import dns.message
import dns.rrset
import dns.flags

HOST = "10.0.2.30"
PORT = 53

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((HOST, PORT))

print(f"Serveur DNS actif sur {HOST}:{PORT}")

while True:
    data, address = server.recvfrom(2048)

    try:
        request = dns.message.from_wire(data)
        print(f"Requête reçue de {address}: {request.question}")

        response = dns.message.make_response(request)

        for question in request.question:
            if question.rdtype == 1 and str(question.name).lower() == "example.com.":
                response.answer.append(
                    dns.rrset.from_text(
                        "example.com.", 300, "IN", "A", "10.0.2.20"
                    )
                )

        server.sendto(response.to_wire(), address)

    except Exception as error:
        print("Erreur DNS:", error)
