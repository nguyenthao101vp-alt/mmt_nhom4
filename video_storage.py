import argparse
import csv
import json
import math
import subprocess
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load_config():
    cfg=json.loads((ROOT/'config.json').read_text(encoding='utf-8'))
    s=cfg['storage_scenario']
    if not (s['assumed_bitrate_mbps']>0 and s['events_per_day']>=0 and s['seconds_per_event']>0 and 0<s['ida_data_shards']<=s['ida_total_shards'] and all(isinstance(d,int) and d>0 for d in s['days'])):
        raise ValueError('Invalid storage_scenario in config.json')
    return cfg


def fraction(value):
    try:
        a,b=str(value).split('/')
        return float(a)/float(b) if float(b) else None
    except (ValueError,ZeroDivisionError,AttributeError):
        return None


def number(value):
    try:
        v=float(value)
        return v if math.isfinite(v) and v>=0 else None
    except (TypeError,ValueError):
        return None


def inspect_video(path,ffprobe):
    command=[ffprobe,'-v','error','-show_entries','format=duration,size,bit_rate:stream=index,codec_type,codec_name,width,height,avg_frame_rate,bit_rate','-of','json',str(path)]
    proc=subprocess.run(command,capture_output=True,text=True,timeout=60)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or 'ffprobe failed')
    info=json.loads(proc.stdout)
    streams=[x for x in info.get('streams',[]) if x.get('codec_type')=='video']
    if not streams:
        raise ValueError('No video stream')
    stream=streams[0]
    fmt=info.get('format',{})
    size=path.stat().st_size
    duration=number(fmt.get('duration'))
    video_bps=number(stream.get('bit_rate'))
    # A container's total bitrate is NOT interchangeable with video stream bitrate.
    container_bps=number(fmt.get('bit_rate'))
    return {'file':str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),'width':stream.get('width'),'height':stream.get('height'),'fps':fraction(stream.get('avg_frame_rate')),'codec':stream.get('codec_name'),'video_bitrate_mbps':video_bps/1e6 if video_bps is not None else None,'container_bitrate_mbps':container_bps/1e6 if container_bps is not None else None,'duration_seconds':duration,'file_size_bytes':size,'file_size_mb':size/1e6,'source':'measured_ffprobe'}


def save_csv(path,headers,rows):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',newline='',encoding='utf-8-sig') as f:
        writer=csv.DictWriter(f,fieldnames=headers)
        writer.writeheader()
        writer.writerows(rows)


def scenarios(cfg):
    s=cfg['storage_scenario']
    bitrate=float(s['assumed_bitrate_mbps'])
    n=s['events_per_day']; duration=s['seconds_per_event']
    factor=s['ida_total_shards']/s['ida_data_shards']
    rows=[]
    for days in s['days']:
        continuous=bitrate*86400*days/8000
        events=bitrate*n*duration*days/8000
        for method,size in [('continuous',continuous),('event_only',events),('event_ida_ideal',events*factor)]:
            rows.append({'scenario_source':'theoretical_assumed_bitrate','bitrate_mbps':bitrate,'days':days,'events_per_day':n,'seconds_per_event':duration,'ida_ratio':factor,'method':method,'storage_gb':round(size,9),'reduction_vs_continuous_percent':round((1-size/continuous)*100,6)})
    return rows


def chart_svg(rows,path):
    # SVG chart generated using only Python standard library; values are theoretical.
    days=max(x['days'] for x in rows)
    values=[x for x in rows if x['days']==days]
    labels={'continuous':'Continuous','event_only':'Events','event_ida_ideal':'Events + IDA'}
    maximum=max(x['storage_gb'] for x in values) or 1
    parts=['<svg xmlns="http://www.w3.org/2000/svg" width="920" height="360" viewBox="0 0 920 360">','<rect width="920" height="360" fill="white"/>',f'<text x="35" y="35" font-family="sans-serif" font-size="20" font-weight="bold">Theoretical storage comparison ({days} days)</text>','<text x="35" y="59" font-family="sans-serif" font-size="12">Assumed bitrate, not measured video data. Units: decimal GB</text>']
    for i,item in enumerate(values):
        y=100+i*80; w=round(item['storage_gb']/maximum*570,2)
        parts.extend([f'<text x="35" y="{y+22}" font-family="sans-serif" font-size="15">{labels[item["method"]]}</text>',f'<rect x="210" y="{y}" width="{w}" height="32" fill="{["#3a6389","#50a08a","#9a80c2"][i]}"/>',f'<text x="{220+w}" y="{y+22}" font-family="sans-serif" font-size="14">{item["storage_gb"]:,.3f} GB</text>'])
    parts.append('</svg>')
    path.write_text('\n'.join(parts),encoding='utf-8')


def main():
    parser=argparse.ArgumentParser(description='Inspect MP4 and calculate theoretical storage scenarios')
    parser.add_argument('--video',type=Path,help='One MP4 file')
    parser.add_argument('--dir',type=Path,help='Directory containing MP4 files')
    parser.add_argument('--scenario-only',action='store_true',help='Only calculate theoretical storage, no video required')
    args=parser.parse_args()
    if sum([bool(args.video),bool(args.dir),args.scenario_only])!=1:
        parser.error('Choose exactly one: --video, --dir, or --scenario-only')
    try:
        cfg=load_config()
        out=ROOT/cfg['paths']['results_dir']
        out.mkdir(parents=True,exist_ok=True)
        if not args.scenario_only:
            if args.video:
                paths=[args.video]
            else:
                if not args.dir.is_dir():
                    raise ValueError(f'Directory not found: {args.dir}')
                it=args.dir.rglob('*') if cfg['video_analysis']['recursive'] else args.dir.iterdir()
                paths=sorted(x for x in it if x.is_file() and x.suffix.lower() in cfg['video_analysis']['extensions'])
            if not paths or any(not x.is_file() or x.suffix.lower() not in cfg['video_analysis']['extensions'] for x in paths):
                raise ValueError('No valid MP4 files. Put MP4 files in video/ or use --scenario-only.')
            measurements=[]; errors=[]
            for path in paths:
                try:
                    measurements.append(inspect_video(path,cfg['tools']['ffprobe']))
                except (OSError,subprocess.TimeoutExpired,ValueError,RuntimeError,json.JSONDecodeError) as exc:
                    errors.append(f'{path}: {exc}')
            for error in errors:
                print('WARNING:',error,file=sys.stderr)
            if not measurements:
                raise RuntimeError('No videos analyzed successfully; video CSV not created.')
            save_csv(out/'video_metadata.csv',list(measurements[0]),measurements)
            print(f'Analyzed {len(measurements)} real video(s): {out/"video_metadata.csv"}')
        rows=scenarios(cfg)
        save_csv(out/'storage_comparison.csv',list(rows[0]),rows)
        chart_svg(rows,out/'storage_comparison.svg')
        print(f'Theoretical scenario CSV: {out/"storage_comparison.csv"}')
        print(f'Theoretical chart: {out/"storage_comparison.svg"}')
        return 0
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as exc:
        print('ERROR:',exc,file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main())
