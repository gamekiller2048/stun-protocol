from enum import IntFlag
from random import SystemRandom
import struct

# don't even ask (via draft-ietf-behave-rfc3489bis-18 RFC 5389)
MAGIC_COOKIE = 0x2112A442

class Method(IntFlag):
    Binding = 0b00000000000001

class Class(IntFlag):
    BindingRequest = 0b00000000000000
    BindingIndication = 0b00000000010000
    BindingSuccess = 0b00000100000000
    BindingError = 0b00000100010000

class AttributeType(IntFlag):
    MappedAddress = 0x0001
    RespondAddress = 0x0002
    XorMappedAddress = 0x0020

class StunHeader:
    def __init__(self, method: Method, cls: Class, message_length: int, magic_cookie: int, transaction_id: bytes) -> None:
        self.method: Method = method
        self.cls: Class = cls
        self.message_length: int = message_length
        self.magic_cookie: int = magic_cookie
        self.transaction_id: bytes = transaction_id

    def pack(self) -> bytes:
        message_type = self.method | self.cls
        assert message_type < (1 << 15)
        assert not (0b11 & self.message_length)

        return struct.pack('>HHI12s', message_type, self.message_length, self.magic_cookie, self.transaction_id)

    @staticmethod
    def unpack(payload: bytes) -> StunHeader:
        assert len(payload) == 20

        message_type, message_length, magic_cookie, transaction_id = struct.unpack('>HHI12s', payload)

        assert magic_cookie == MAGIC_COOKIE
        assert message_type < (1 << 15)
        assert not (0b11 & message_length)

        method = Method(0b11111011101111 & message_type)
        cls = Class(0b00000100010000 & message_type)

        return StunHeader(method, cls, message_length, magic_cookie, transaction_id)

class StunAttribute:
    def __init__(self, type: AttributeType, length: int, value) -> None:
        self.type: AttributeType = type
        self.length: int = length
        self.value = value

class StunBody:
    def __init__(self, attributes: list[StunAttribute]) -> None:
        self.attributes: list[StunAttribute] = attributes

    def pack(self) -> bytes:
        assert not self.attributes # TODO: pack the body
        return b''

    @staticmethod
    def unpack(payload, transaction_id: bytes) -> StunBody:
        attributes = []

        off = 0
        while off  < len(payload):
            attr_type, attr_length = struct.unpack('>HH', payload[off: off + 4])
            attr_type = AttributeType(attr_type)

            attr_value_payload = payload[off + 4 : off + 4 + attr_length]
            attr_value = None

            match attr_type:
                case AttributeType.XorMappedAddress:
                    pad, family, x_port = struct.unpack('>BBH', attr_value_payload[:4])
                    assert pad == 0

                    port = x_port ^ (MAGIC_COOKIE >> 16)
                    
                    if family == 0x01: #IPV4
                        x_address = struct.unpack('>I', attr_value_payload[4: 4 + 32])[0]
                        address = x_address ^ MAGIC_COOKIE
                        address = (address >> 24, address >> 16 & 0xFF, address >> 8 & 0xFF, address & 0xFF)
                    elif family == 0x02: #IPV6
                        x_address = struct.unpack('>Q', attr_value_payload[4: 4 + 64])[0]
                        address = x_address ^ (MAGIC_COOKIE.to_bytes() + transaction_id)
                        address = address.hex()
                    else:
                        raise RuntimeError(f'invalid family address {family}')
                    
                    attr_value = {'port': port, 'address': address}
                
                case _:
                    assert RuntimeError('')

            off += 16 + 16 + attr_length
            off += off % 32

            attributes.append(StunAttribute(attr_type, attr_length, attr_value))

        return StunBody(attributes)

class StunPacket:
    def __init__(self, header: StunHeader, body: StunBody) -> None:
        self.header: StunHeader = header
        self.body: StunBody = body
    
    def pack(self) -> bytes:
        return self.header.pack() + self.body.pack()
    
    @staticmethod
    def unpack(payload: bytes, transaction_id: bytes) -> StunPacket:
        header = StunHeader.unpack(payload[:20])
        body = StunBody.unpack(payload[20:], transaction_id)

        return StunPacket(header, body)


def stun_default(method: Method, cls: Class):
    # 12 + 4 + 2 + 2 = 20
    cryptogen = SystemRandom()
    transaction_id = cryptogen.randbytes(12)

    message_length = 0
    return StunPacket(StunHeader(method, cls, message_length, MAGIC_COOKIE, transaction_id), StunBody([]))

