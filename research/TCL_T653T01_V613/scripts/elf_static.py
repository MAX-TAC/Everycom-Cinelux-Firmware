"""Small bounds-checked little-endian ELF reader. Does not load executable code."""
import bisect
import struct


class ELF:
    def __init__(self,data):
        self.data=data
        if data[:4]!=b'\x7fELF' or data[5]!=1 or data[4] not in (1,2):
            raise ValueError('Only little-endian ELF32/ELF64 supported')
        self.bits=32*data[4]
        self.type,self.machine=struct.unpack_from('<HH',data,16)
        self.entry=struct.unpack_from('<I' if self.bits==32 else '<Q',data,24)[0]
        if self.bits==32:
            offset=struct.unpack_from('<I',data,32)[0]; entsize,count,names=struct.unpack_from('<HHH',data,46)
            fmt='<10I'
        else:
            offset=struct.unpack_from('<Q',data,40)[0]; entsize,count,names=struct.unpack_from('<HHH',data,58)
            fmt='<IIQQQQIIQQ'
        if offset+entsize*count>len(data): raise ValueError('Truncated section table')
        self.sections=[]
        for i in range(count):
            s=struct.unpack_from(fmt,data,offset+entsize*i)
            self.sections.append(dict(index=i,nameoff=s[0],type=s[1],flags=s[2],address=s[3],offset=s[4],size=s[5],link=s[6],info=s[7],align=s[8],entsize=s[9]))
        if count:
            if names>=count: raise ValueError('Extended ELF section naming not supported')
            strings=self.section_data(names)
            for s in self.sections: s['name']=self.string(strings,s['nameoff'])
        self._tables={}

    @staticmethod
    def string(data,at):
        if at<0 or at>=len(data): return ''
        end=data.find(b'\0',at)
        return data[at:end if end>=0 else len(data)].decode('utf-8',errors='replace')

    def section_data(self,index):
        s=self.sections[index]
        if s['type']==8: return b''
        if s['offset']+s['size']>len(self.data): raise ValueError('Truncated ELF section')
        return self.data[s['offset']:s['offset']+s['size']]

    def section(self,name):
        return next((s for s in self.sections if s['name']==name),None)

    def table(self,idx):
        if idx in self._tables: return self._tables[idx]
        s=self.sections[idx]
        strings=self.section_data(s['link']); entries=[]
        if not s['entsize']: return []
        for offset in range(s['offset'],s['offset']+s['size'],s['entsize']):
            if self.bits==32:
                name,value,size,info,other,index=struct.unpack_from('<IIIBBH',self.data,offset)
            else:
                name,info,other,index,value,size=struct.unpack_from('<IBBHQQ',self.data,offset)
            entries.append(dict(name=self.string(strings,name),value=value,size=size,
                defined=index!=0,type=info&15,binding=info>>4,visibility=other&3,table=s['name'],section=index))
        self._tables[idx]=entries
        return entries

    def symbols(self):
        return [s for sec in self.sections if sec['type'] in (2,11) for s in self.table(sec['index']) if s['name']]

    def dynamic(self):
        result={'needed':[],'soname':None}
        for sec in self.sections:
            if sec['type']!=6 or not sec['entsize']: continue
            strings=self.section_data(sec['link'])
            for at in range(sec['offset'],sec['offset']+sec['size'],sec['entsize']):
                tag,value=struct.unpack_from('<II' if self.bits==32 else '<QQ',self.data,at)
                if tag==1: result['needed'].append(self.string(strings,value))
                if tag==14: result['soname']=self.string(strings,value)
        return result

    def module_info(self):
        result={}
        sec=self.section('.modinfo')
        if sec:
            for item in self.section_data(sec['index']).split(b'\0'):
                if b'=' in item:
                    key,value=item.decode(errors='replace').split('=',1)
                    result.setdefault(key,[]).append(value)
        return result

    def versions(self):
        sec=self.section('__versions')
        if not sec: return {}
        data=self.section_data(sec['index']); result={}; width=self.bits//8
        # Linux struct modversion_info: unsigned long crc; char name[64-sizeof(long)]
        if len(data)%64: raise ValueError('Unexpected __versions record size')
        for at in range(0,len(data),64):
            crc=int.from_bytes(data[at:at+width],'little')
            name=self.string(data[at+width:at+64],0)
            if name: result[name]=f'{crc&0xffffffff:08x}'
        return result

    def exports(self,symbols):
        # __ksymtab symbols denote actual kernel exports, not all global defs.
        names={s['name'][len('__ksymtab_'):] for s in symbols if s['defined'] and s['name'].startswith('__ksymtab_')}
        for r in self.relocations({'__ksymtab','__ksymtab_gpl','__ksymtab_unused','__ksymtab_unused_gpl'}):
            if r['address']%12==0 and r['target']: names.add(r['target'])
        return sorted(names)

    def crc_exports(self,symbols):
        result={}
        for s in symbols:
            if not s['defined'] or not s['name'].startswith('__crc_'): continue
            if s['section']==0xfff1: value=s['value']
            elif 0<s['section']<len(self.sections):
                sec=self.sections[s['section']]; at=sec['offset']+s['value']-sec['address']
                value=struct.unpack_from('<I',self.data,at)[0]
            else: continue
            result[s['name'][6:]]=f'{value&0xffffffff:08x}'
        names={}
        for r in self.relocations({'__ksymtab','__ksymtab_gpl'}):
            if r['address']%12==0:
                names[(r['section'].replace('__ksymtab','__kcrctab'),r['address']//12)]=r['target']
        for r in self.relocations({'__kcrctab','__kcrctab_gpl'}):
            name=names.get((r['section'],r['address']//4))
            if name and r['target_section']==0xfff1:
                result[name]=f'{(r["target_value"]+(r["addend"] or 0))&0xffffffff:08x}'
        return result

    def relocations(self,only_sections=None):
        for sec in self.sections:
            if sec['type'] not in (4,9) or not sec['entsize']: continue
            symbols=self.table(sec['link'])
            target=self.sections[sec['info']] if sec['info']<len(self.sections) else None
            if only_sections is not None and (not target or target['name'] not in only_sections): continue
            for at in range(sec['offset'],sec['offset']+sec['size'],sec['entsize']):
                fmt=('<IIi' if sec['type']==4 else '<II') if self.bits==32 else ('<QQq' if sec['type']==4 else '<QQ')
                vals=struct.unpack_from(fmt,self.data,at); offset,info=vals[:2]
                symidx=info>>(8 if self.bits==32 else 32)
                typ=info&((1<<(8 if self.bits==32 else 32))-1)
                sym=symbols[symidx]
                yield dict(section=target['name'] if target else None,section_index=sec['info'],
                    address=offset,type=typ,target=sym['name'],target_section=sym['section'],
                    target_value=sym['value'],addend=vals[2] if sec['type']==4 else None)

    def function_bytes(self,sym):
        sec=self.sections[sym['section']]
        address=sym['value']&~1 if self.machine==40 else sym['value']
        at=sec['offset']+address-sec['address']
        return address,self.data[at:at+sym['size']]

    def signature(self):
        marker=b'~Module signature appended~\n'
        if not self.data.endswith(marker): return {'appended':False}
        at=len(self.data)-len(marker)-12
        algo,hashid,idtype,signer_len,keyid_len=struct.unpack_from('5B',self.data,at)
        return dict(appended=True,algo=algo,hash=hashid,id_type=idtype,signer_len=signer_len,
            key_id_len=keyid_len,sig_len=struct.unpack_from('>I',self.data,at+8)[0],
            verified=False)
