import os
from pathlib import Path
from sqlalchemy import create_engine, Column, String, JSON
from sqlalchemy.orm import declarative_base, sessionmaker

DATA = Path(os.environ.get('ARBOR_DATA_DIR', Path(__file__).resolve().parents[1] / 'data'))
DATA.mkdir(parents=True, exist_ok=True)
engine = create_engine('sqlite:///' + str(DATA / 'arbor.db'), connect_args={'check_same_thread': False})
Session = sessionmaker(bind=engine)
Base = declarative_base()

class Record(Base):
    __tablename__ = 'records'
    id = Column(String, primary_key=True)
    kind = Column(String, index=True)
    data = Column(JSON, nullable=False)

Base.metadata.create_all(engine)

def save(kind, data):
    with Session() as s:
        s.merge(Record(id=data['id'], kind=kind, data=data))
        s.commit()
    return data

def get(id, kind=None):
    with Session() as s:
        r = s.get(Record, id)
        return r.data if r and (not kind or r.kind == kind) else None

def all_records(kind):
    with Session() as s:
        return [r.data for r in s.query(Record).filter_by(kind=kind).all()]
