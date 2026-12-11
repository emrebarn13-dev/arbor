from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import sys

root=Path(__file__).parent
font_path=Path('C:/Windows/Fonts/segoeuib.ttf')
def mark(draw,x,y,scale,fill):
    for points in [[(3,34),(16,6),(23,6),(10,34)],[(23,6),(37,34),(29,34),(18.5,12.5)],[(13,24),(27,24),(30,30),(10,30)]]:
        draw.polygon([(round(x+a*scale),round(y+b*scale)) for a,b in points],fill=fill)
icon=Image.new('RGBA',(256,256),'white');draw=ImageDraw.Draw(icon)
mark(draw,0,0,6.4,'#c42b31')
icon.save(root/'Arbor.ico',sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
wizard=Image.new('RGB',(164,314),'#c42b31');draw=ImageDraw.Draw(wizard)
mark(draw,21,27,2.7,'#ffffff')
draw.text((22,145),'arbor.',font=ImageFont.truetype(str(font_path),31),fill='white')
for i,line in enumerate(['APPLICATION','SECURITY','INTELLIGENCE']):
    draw.text((23,205+i*18),line,font=ImageFont.truetype(str(font_path),10),fill='#f5d6d7')
draw.text((23,282),'VERSION 1.5.0',font=ImageFont.truetype(str(font_path),9),fill='white')
wizard.save(root/'wizard.bmp')
small=Image.new('RGB',(55,55),'white');mark(ImageDraw.Draw(small),1,1,1.35,'#c42b31');small.save(root/'wizard-small.bmp')
print('Created original Arbor icon and installer artwork.')
