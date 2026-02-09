import stun
import os
import socket
from pprint import pprint

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

stun_ip = socket.gethostbyname('stun.l.google.com')
stun_addr = (stun_ip, 19302)


request = stun.stun_default(stun.Method.Binding, stun.Class.BindingRequest)

sock.sendto(request.pack(), stun_addr)

response = stun.StunPacket.unpack(sock.recv(1024), request.header.transaction_id)

pprint(vars(response.body.attributes[0]))
