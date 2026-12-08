import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';
import { BuildIdentity } from '../api.models';

/** Which build the installation runs — the version and the commit the footer shows. */
@Injectable({ providedIn: 'root' })
export class BuildApi {
    private readonly http = inject(HttpClient);

    identity(): Observable<BuildIdentity> {
        return this.http.get<BuildIdentity>('/api/v1/build');
    }
}
