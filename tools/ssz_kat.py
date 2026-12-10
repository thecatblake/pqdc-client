from ssz.bitfields import BitVector, ProgressiveBitList
from ssz.byte_arrays import ByteList, ByteVector
from ssz.collections import List, ProgressiveList, Vector
from ssz.container import Container, ProgressiveContainer, active_fields
from ssz.uint import Uint16, Uint64, Uint256
from ssz.boolean import Boolean
from eth_consensus_specs.utils.ssz.bytes import Bytes32

class V5(Vector[Uint64]): LENGTH = 5
class L100(List[Uint64]): LIMIT = 100
class PL(ProgressiveList[Uint64]): pass
class PL16(ProgressiveList[Uint16]): pass
class PLB(ProgressiveList[Boolean]): pass
class BV10(BitVector): LENGTH = 10
class BL100(ByteList): LIMIT = 100
class B96(ByteVector): LENGTH = 96
class C(Container):
    a: Uint64
    b: PL16
    c: Bytes32
class LC(List[C]): LIMIT = 8
class PC(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=4, gaps=(1,))
    x: Uint64
    y: LC
    z: BV10
class VC(Vector[C]): LENGTH = 2
def show(name, v):
    print(f'("{name}", "{v.encode_bytes().hex()}", "{bytes(v.hash_tree_root()).hex()}"),')
show("u64", Uint64(0x0102030405060708))
show("u256", Uint256(2**200+7))
show("v5", V5(data=[1,2,3,4,5]))
show("l100", L100(data=[1,2,3]))
for n in (0,1,5,6,100): show(f"pl{n}", PL(data=list(range(n))))
show("plb", PLB(data=[Boolean(i%3==0) for i in range(70)]))
for n in (0,1,8,256,257,1300): show(f"pbl{n}", ProgressiveBitList(data=[i%3==0 for i in range(n)]))
show("bv10", BV10(data=[1,0,1,1,0,0,0,0,1,1]))
show("bl100", BL100(data=b"hello"))
show("b96", B96(bytes(range(96))))
c1 = C(a=7, b=PL16(data=[1,2,3]), c=Bytes32(b"\x11"*32)); c2 = C(a=9)
show("c", c1)
show("lc", LC(data=[c1, c2]))
show("vc", VC(data=[c2, c1]))
show("pc", PC(x=5, y=LC(data=[c1]), z=BV10(data=[1]*10)))
show("pc0", PC())
